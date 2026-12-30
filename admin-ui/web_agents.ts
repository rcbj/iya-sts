// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agents.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENTS (#3028), drawn in the browser from `GET
// /admin-api/agents` (`mgmt-api/agents_api.ts`): the realm's agents, each
// an entry under `ou=agents` and none of them a person, a client, a
// service account or a device. `?agent=<id>` is one agent. The acts post
// to `/admin/agents` and so reach `POST /admin-api/agents/<action>`
// (rule 7). A GET form only navigates: the runtime leaves a non-POST
// form to the address bar.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');
import GovernancePage = require('./web_agent_governance');
import AgentPeople = require('./web_agent_people');
import AgentHostsPage = require('./web_agent_hosts');
import DocLinks = require('../common/web_doc_links');
import HttpStatus = require('../common/http_status');

type Json = any;

const PAGE = '/admin/agents';

const NEW = '/admin/agents/new';

const LIFECYCLES = ['pending', 'active', 'suspended', 'restricted',
  'quarantined',
  'expired', 'revoked', 'terminated'];

/**
 * Draws Directory → Agents from its view.
 */
class AgentsPage {
  /**
   * One act's form. The hidden action is the operation's last segment.
   *
   * @param id - the agent, or '' for a create
   * @param action - the act
   * @param fields - the HTML of its fields
   * @param button - the button's HTML label
   * @param danger - whether it is destructive
   * @returns the HTML
   */
  static form(id: string, action: string, fields: string, button: string,
              danger?: boolean): string {
    const esc = WebKit.esc;
    return '<form method="post" action="' + PAGE + '"' +
      (id ? ' class="inline"' : '') + '>' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      (id ? '<input type="hidden" name="id" value="' + esc(id) + '">' : '') +
      fields + '<button type="submit"' +
      (danger ? ' class="danger"' : '') + '>' + button + '</button></form>';
  }

  /**
   * A labelled text input.
   *
   * @param id - the input's id
   * @param name - the field name
   * @param label - the label as HTML
   * @param value - the current value
   * @param max - the maximum length
   * @param more - optional; other attributes of the box
   * @returns the HTML
   */
  static textRow(id: string, name: string, label: string, value: string,
                 max: number, more: string = ''): string {
    const esc = WebKit.esc;
    return '<div class="formrow"><label for="' + esc(id) + '">' + label +
      '</label><input type="text" id="' + esc(id) + '" name="' +
      esc(name) + '" size="32" maxlength="' + String(max) + '" value="' +
      esc(value || '') + '"' + more + '></div>';
  }

  /**
   * One row of a definition table.
   *
   * @param label - the heading as HTML
   * @param value - the cell as HTML
   * @returns the HTML
   */
  static row(label: string, value: string): string {
    return '<tr><th>' + label + '</th><td>' + value + '</td></tr>';
  }

  /**
   * A lifecycle state in the page's language. A state the catalogs do not
   * name is drawn as it came, and none as a dash.
   *
   * @param t - the translator
   * @param state - the state
   * @returns the HTML
   */
  static stateText(t: Json, state: unknown): string {
    return state ? t.html('consoleAgents.state', { state: String(state) })
                 : '—';
  }

  /**
   * A yes or a no in the page's language.
   *
   * @param t - the translator
   * @param value - the value
   * @returns the HTML
   */
  static yesNo(t: Json, value: unknown): string {
    return value === true ? t.html('consoleAgents.yes')
                          : t.html('consoleAgents.no');
  }

  /**
   * The register: the way to the create page for a writer, the filter and
   * the page.
   *
   * @param t - the translator
   * @param v - the list answer
   * @param c - the render context
   * @returns the HTML
   */
  static list(t: Json, v: Json, c: Json): string {
    const esc = WebKit.esc;
    const filter = v.filter || {};
    const params: Json = {};
    if (filter.q) {
      params.q = filter.q;
    }
    if (filter.lifecycle) {
      params.lifecycle = filter.lifecycle;
    }
    if (filter.owner) {
      params.owner = filter.owner;
    }
    if (v.perPage) {
      params.per = String(v.perPage);
    }
    const nav = WebKit.pageNavPair(PAGE, params, v.agentsPaging ||
      { pages: 1 }, t);
    // What the filter held when a search was pressed, or else what was asked.
    const now = AgentPeople.draftOf(v.state, '', 'owner') || filter;
    const life = String(now.lifecycle || '');
    const options = ['<option value="">' + t.html('consoleAgents.all') +
      '</option>'].concat(LIFECYCLES.map(function (state: string): string {
      return '<option value="' + esc(state) + '"' +
        (state === life ? ' selected' : '') + '>' +
        AgentsPage.stateText(t, state) + '</option>';
    })).join('');
    const form = '<form method="get" action="' + PAGE + '">' +
      AgentPeople.defaultButton(t.html('consoleAgents.apply')) +
      (v.perPage ? '<input type="hidden" name="per" value="' +
        esc(String(v.perPage)) + '">' : '') +
      '<div class="formrow"><label for="agents-q">' +
      t.html('consoleAgents.filter') + '</label>' +
      '<input type="text" id="agents-q" name="q" size="24" ' +
      'maxlength="256" value="' + esc(now.q || '') + '">' +
      '<label for="agents-lifecycle">' +
      t.html('consoleAgents.lifecycle') + '</label>' +
      '<select id="agents-lifecycle" name="lifecycle">' + options +
      '</select></div><div class="fg">' + AgentPeople.cell(t, 'owner',
        t.html('consoleAgents.owner'), now.owner, PAGE,
        (v.state || {}).finds, '') + '</div><div class="formrow">' +
      '<button type="submit">' + t.html('consoleAgents.apply') +
      '</button></div></form>';
    const agents: Json[] = v.agents || [];
    const rows = agents.map(function (agent: Json): string {
      const href = PAGE + '?agent=' + encodeURIComponent(
        String(agent.id || ''));
      // A uuid wraps over many lines in a narrow column, so the link shows
      // its start on one line and the whole id on hover (rcbj, 2026-12-29),
      // the `oneline` rule admin.ts already draws.
      return '<tr><td><a href="' + esc(href) + '" title="' +
        esc(agent.id) + '"><code class="oneline">' +
        esc(agent.id) + '</code></a></td><td>' +
        esc(agent.displayName || '—') + '</td><td>' +
        esc(agent.purpose || '—') + '</td><td>' +
        esc(agent.owner || '—') + '</td><td>' +
        esc(agent.sponsor || '—') + '</td><td>' +
        AgentsPage.stateText(t, agent.lifecycle) + '</td><td>' +
        AgentsPage.stateText(t, agent.effectiveLifecycle) + '</td><td>' +
        esc(WebKit.instantText(agent.expiresAt)) + '</td></tr>';
    }).join('');
    const table = '<div class="wide"><table class="grid"><caption>' +
      t.html('consoleAgents.page') + '</caption><thead><tr><th>' +
      t.html('consoleAgents.id') + '</th><th>' +
      t.html('consoleAgents.displayName') + '</th><th>' +
      t.html('consoleAgents.purpose') + '</th><th>' +
      t.html('consoleAgents.owner') + '</th><th>' +
      t.html('consoleAgents.sponsor') + '</th><th>' +
      t.html('consoleAgents.lifecycle') + '</th><th>' +
      t.html('consoleAgents.effective') + '</th><th>' +
      t.html('consoleAgents.expires') + '</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="8">' +
        t.html('consoleAgents.empty') + '</td></tr>') +
      '</tbody></table></div>';
    return (c.write ? WebKit.createLink(NEW, t.html('consoleAgents.newAgent'))
        : '') + WebKit.frame(form + nav.head + table + nav.foot);
  }

  /**
   * Directory → Agents → New agent (#3256), from the answer of
   * `GET /admin-api/agents/new`: the one create form, its required fields
   * called out as New user's are.
   *
   * @param view - the answer, with `state` after a search or a refusal
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static newBody(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const finds = ((view || {}).state || {}).finds;
    const button = t.html('consoleAgents.create');
    const text = (name: string, max: number): Json =>
      ({ label: t.html('consoleAgents.' + name), attrs: { maxlength: max } });
    const who = (name: string, label: string): Json =>
      AgentPeople.words(t, name, label, NEW, finds);
    return WebKit.note(t.html('consoleAgents.lead')) +
      WebKit.createForm(view || {}, {
        post: NEW, action: 'create',
        heading: t.html('consoleAgents.newAgent'), button: button,
        before: AgentPeople.defaultButton(button) +
          WebKit.note(t.html('consoleAgents.newNote')),
        words: {
          owner: who('owner', t.html('consoleAgents.owner')),
          sponsor: who('sponsor', t.html('consoleAgents.sponsor')),
          operators: who('operators',
                         t.html('consoleAgents.governance.operators')),
          deputy: who('deputy', t.html('consoleAgents.governance.deputy')),
          displayName: { label: t.html('consoleAgents.displayName'),
                         attrs: { maxlength: 256,
                                  'data-existing': 'agents' } },
          purpose: text('purpose', 1024),
          description: text('description', 1024),
          expiresAt: Object.assign(text('expires', 64),
            { placeholder: '2027-01-31T00:00:00Z' })
        }
      }, t);
  }

  /**
   * Who answers for the agent: each is searched for, and one button saves
   * all of them.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static peopleForm(t: Json, agent: Json, state: Json): string {
    const s = state || {};
    const draft = AgentPeople.draftOf(s, 'update', 'owner');
    const button = t.html('consoleAgents.people.save');
    const cell = (name: string, label: string): string => AgentPeople.cell(t,
      name, label, draft ? AgentPeople.held(draft, name) : agent[name], PAGE,
      s.finds);
    return WebKit.frame('<h3>' + t.html('consoleAgents.people.heading') +
      '</h3>' + WebKit.note(t.html('consoleAgents.people.note')) +
      GovernancePage.form(String(agent.id || ''), 'update',
        AgentPeople.defaultButton(button) + '<div class="fg">' +
        cell('owner', t.html('consoleAgents.owner')) +
        cell('sponsor', t.html('consoleAgents.sponsor')) +
        cell('deputy', t.html('consoleAgents.governance.deputy')) +
        cell('operators', t.html('consoleAgents.governance.operators')) +
        '</div>', button));
  }

  /**
   * One agent, and the acts a writer may post.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param c - the render context
   * @param live - its live delegations
   * @param sessions - its newest sessions
   * @param schemas - the versions of its schemas
   * @param state - the page's state after a search
   * @param places - where it runs, or null where that could not be read
   * @param schemas - the versions of its schemas
   * @returns the HTML
   */
  static detail(t: Json, agent: Json, c: Json, live: Json[] = [],
                sessions: Json[] = [], state: Json = null,
                places: Json[] | null = null,
                schemas: Json = {}): string {
    const esc = WebKit.esc;
    const change = agent.lifecycleChange;
    const changeCell = change
      ? AgentsPage.stateText(t, change.from) + ' → ' +
        AgentsPage.stateText(t, change.to) + ' ' +
        esc(change.actor) + ' ' + esc(WebKit.instantText(change.at)) +
        (change.reason ? ' ' + esc(ReasonField.said(change.reason, t)) : '')
      : '—';
    const table = '<div class="wide"><table class="grid"><tbody>' +
      AgentsPage.row(t.html('consoleAgents.id'),
        '<code>' + esc(agent.id) + '</code>') +
      AgentsPage.row(t.html('consoleAgents.displayName'),
        esc(agent.displayName || '—')) +
      AgentsPage.row(t.html('consoleAgents.purpose'),
        esc(agent.purpose || '—')) +
      AgentsPage.row(t.html('consoleAgents.description'),
        esc(agent.description || '—')) +
      AgentsPage.row(t.html('consoleAgents.owner'),
        esc(agent.owner || '—')) +
      AgentsPage.row(t.html('consoleAgents.sponsor'),
        esc(agent.sponsor || '—')) +
      AgentsPage.row(t.html('consoleAgents.lifecycle'),
        AgentsPage.stateText(t, agent.lifecycle)) +
      AgentsPage.row(t.html('consoleAgents.effective'),
        AgentsPage.stateText(t, agent.effectiveLifecycle)) +
      AgentsPage.row(t.html('consoleAgents.expires'),
        esc(WebKit.instantText(agent.expiresAt))) +
      AgentsPage.row(t.html('consoleAgents.approvalPolicy'),
        '<code>' + esc(agent.approvalPolicy || 'agent-approval') +
        '</code>') +
      AgentsPage.row(t.html('consoleAgents.unassessedRisk'),
        agent.unassessedRisk ? '<code>' + esc(agent.unassessedRisk) +
          '</code>' : t.html('consoleAgents.unassessedDefault')) +
      AgentsPage.row(t.html('consoleAgents.onwardOnly'),
        t.html(agent.onwardOnly === true ? 'consoleAgents.onwardOnlyValue'
          : 'consoleAgents.onwardDirect')) +
      AgentsPage.row(t.html('consoleAgentHosts.runsOn'),
        AgentHostsPage.placesOf(t, agent, places, c)) +
      AgentsPage.row(t.html('consoleAgents.risk'),
        '<a href="/admin/agent-risk?agent=' +
        esc(encodeURIComponent(String(agent.id || ''))) + '">' +
        t.html('consoleAgents.showRisk') + '</a>') +
      AgentsPage.row(t.html('console.nav.agent-delegations'),
        '<a href="/admin/agent-delegations?agent=' +
        esc(encodeURIComponent(String(agent.id || ''))) + '">' +
        t.html('consoleAgents.showDelegations') + '</a>') +
      AgentsPage.row(t.html('console.nav.agent-holds'),
        '<a href="/admin/agent-holds?agent=' +
        esc(encodeURIComponent(String(agent.id || ''))) + '">' +
        t.html('consoleAgents.showHolds') + '</a>') +
      AgentsPage.row(t.html('consoleAgents.createdBy'),
        esc(agent.createdBy || '—') +
        (agent.createdAt ? ' ' + esc(WebKit.instantText(agent.createdAt)) :
          '')) +
      AgentsPage.row(t.html('consoleAgents.reason'), changeCell) +
      '</tbody></table></div>';
    const forms = c.write ? GovernancePage.forms(t, agent, live, state)
                          : null;
    // A sub-tab each. The acts keep the reader on the one they pressed.
    const panels: [string, string][] = [
      ['overview', WebKit.frame(table) +
        (forms ? AgentsPage.updateForm(t, agent) : '')],
      ['people', forms ? AgentsPage.peopleForm(t, agent, state) +
        forms.offer : ''],
      ['credentials', WebKit.frame(AgentsPage.credentialTable(t, agent) +
        AgentsPage.attestationTable(t, agent)) +
        (forms ? AgentsPage.credentialForms(t, agent, state) : '')],
      ['limits', WebKit.frame(GovernancePage.table(t, agent)) +
        (forms ? forms.change : '') +
        (c.security ? AgentsPage.policyForm(t, agent, state) +
          AgentsPage.riskForm(t, agent) + AgentsPage.onwardForm(t, agent)
          : '')],
      ['schemas', WebKit.frame(AgentsPage.schemaTable(t, schemas)) +
        (c.security ? AgentsPage.schemaForm(t, agent, state) : '')],
      ['state', forms ? AgentsPage.acts(t, agent) + forms.quarantine +
        forms.review + forms.drill : ''],
      ['record', WebKit.frame(AgentsPage.sessionTable(t, sessions) +
        GovernancePage.trail(t, String(agent.id || '')))]];
    return '<p><a href="' + PAGE + '">' + t.html('consoleAgents.back') +
      '</a></p>' + AgentsPage.waiting(t, agent, !!c.write) +
      WebKit.subTabbedPanels(String(agent.displayName ||
        agent.id), panels.map(([name, html]): Json => ({
        id: 'agent-' + name, html: html, docs: DocLinks.forConsolePage(PAGE),
        label: t.text('consoleAgents.tab', { name: name }) })));
  }

  /**
   * What an agent that works still cannot use. A credential recorded for a
   * pending agent starts inactive, and activating the agent does not activate
   * it, nor does resuming the agent bring back one that is suspended. So the
   * page says it above its tabs, where the reader is after pressing either,
   * with the act beside each.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param write - whether the reader may change it
   * @returns the HTML, '' where there is nothing to say
   */
  static waiting(t: Json, agent: Json, write: boolean): string {
    const esc = WebKit.esc;
    const rows = (Array.isArray(agent.credentials) ? agent.credentials : [])
      .filter((cred: Json) =>
        ['inactive', 'suspended'].indexOf(cred.status) >= 0);
    if (!rows.length ||
        ['active', 'restricted'].indexOf(agent.effectiveLifecycle) < 0) {
      return '';
    }
    return '<div class="warn" id="agent-credentials-waiting">' +
      t.html('consoleAgents.credentialsWaiting') + '<ul>' +
      rows.map((cred: Json): string => '<li>' + esc(cred.kind) + ' <code>' +
        esc(cred.ref || cred.subject || cred.id) + '</code>: ' +
        t.html('consoleAgents.credentialState',
          { state: String(cred.status) }) + ' ' +
        (write ? AgentsPage.form(String(agent.id || ''), 'activateCredential',
          '<input type="hidden" name="credential" value="' +
          esc(cred.id) + '">',
          t.html('consoleAgents.activateCredential')) : '') + '</li>')
        .join('') + '</ul></div>';
  }

  /**
   * The versions of the agent's schemas, and what an administrator has to
   * know of them: that a missing reason is only recorded, that they are
   * nearly full, or that they cannot be read.
   *
   * @param t - the translator
   * @param schemas - `versions`, `fullPercent`, `reasonOnlyRecorded` and
   *   `unreadable`
   * @returns the HTML
   */
  static schemaTable(t: Json, schemas: Json): string {
    const esc = WebKit.esc;
    const said = schemas || {};
    const rows = (said.versions || []).map(function (one: Json): string {
      return '<tr><td><code>' + esc(one.operation) + '</code></td><td>' +
        t.html('consoleAgents.schemaUse', { use: one.use }) + '</td><td>' +
        esc(one.version) + (one.current ? ' ' +
          t.html('consoleAgents.schemaCurrent') : '') + '</td><td>' +
        t.html('consoleAgents.schemaSource', { source: one.source }) +
        '</td><td>' + t.html('consoleAgents.schemaReason',
          { reason: one.reason }) + '</td><td>' +
        esc(WebKit.instantText(one.at)) + ' ' + esc(one.by) +
        '</td><td><details><summary><code>' +
        esc(one.digest) + '</code></summary><pre>' + esc(one.schema) +
        '</pre></details></td></tr>';
    }).join('');
    const notes = [said.unreadable ? 'schemaUnreadable' : '',
      said.reasonOnlyRecorded ? 'schemaReasonOnlyRecorded' : '',
      said.nearlyFull ? 'schemaNearlyFull' : ''].filter(Boolean)
      .map((name) => WebKit.note(t.html('consoleAgents.' + name,
        {}))).join('') + (said.maxVersions ? WebKit.note(t.html(
      'consoleAgents.schemaLimit', { percent: said.fullPercent,
        versions: said.maxVersions, characters: said.maxCharacters })) : '');
    return notes + '<div class="wide">' +
      '<table class="grid" id="agent-schemas"><caption>' +
      t.html('consoleAgents.schemas') + '</caption><thead><tr>' +
      ['schemaOperation', 'schemaUseHead', 'schemaVersion',
       'schemaSourceHead', 'schemaReasonHead', 'schemaRegistered',
       'schemaDigest'].map(function (name: string): string {
        return '<th>' + t.html('consoleAgents.' + name) + '</th>';
      }).join('') + '</tr></thead><tbody>' + rows +
      '</tbody></table></div>';
  }

  /**
   * Registers the next version of one schema: a Security Administrator's.
   * The operation is searched for, as the other operations on these pages
   * are. `*` can still be typed: the register does not list it, and with
   * no schema it makes every consequential operation require a reason.
   * The schema text is not a name of anything this realm holds.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static schemaForm(t: Json, agent: Json, state?: Json): string {
    const pick = function (name: string, label: string,
                           values: string[], key: string): string {
      return '<div class="formrow"><label for="agents-schema-' + name +
        '">' + t.html('consoleAgents.' + label) + '</label><select id="' +
        'agents-schema-' + name + '" name="' + name + '">' +
        values.map((one) => '<option value="' + one + '">' +
          t.html('consoleAgents.' + key, { [name]: one }) + '</option>')
          .join('') + '</select></div>';
    };
    const draft = AgentPeople.draftOf(state, 'registerSchema',
      'schemaOperation') || {};
    return WebKit.frame(AgentsPage.form(String(agent.id || ''),
      'registerSchema', AgentPeople.defaultButton(
        t.html('consoleAgents.registerSchema')) + '<div class="fg">' +
        AgentPeople.cell(t, 'schemaOperation',
          t.html('consoleAgents.schemaOperation'), draft.operation, PAGE,
          (state || {}).finds, '') + '</div>' +
        pick('use', 'schemaUseHead', ['request', 'result'], 'schemaUse') +
        pick('source', 'schemaSourceHead', ['administrator', 'mcp'],
             'schemaSource') +
        '<div class="formrow"><label for="agents-schema-schema">' +
        t.html('consoleAgents.schemaText') + '</label><textarea ' +
        'id="agents-schema-schema" name="schema" rows="8" ' +
        'maxlength="16384"></textarea></div><p>' +
        t.html('consoleAgents.schemaHelp') + '</p>',
      t.html('consoleAgents.registerSchema')));
  }

  /**
   * Which policy decides the agent's standing approvals: a Security
   * Administrator's to say. Searched for, because a realm can hold as many
   * policies as applications; the operation refuses one it lacks.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static policyForm(t: Json, agent: Json, state?: Json): string {
    const draft = AgentPeople.draftOf(state, 'setApprovalPolicy', 'policy') ||
      { policy: agent.approvalPolicy };
    return WebKit.frame(AgentsPage.form(String(agent.id || ''),
      'setApprovalPolicy', AgentPeople.defaultButton(
        t.html('consoleAgents.setApprovalPolicy')) + '<div class="fg">' +
        AgentPeople.cell(t, 'policy', t.html('consoleAgents.approvalPolicy'),
          draft.policy, PAGE, (state || {}).finds, '') + '</div><p>' +
        t.html('consoleAgents.approvalPolicyHelp') + '</p>',
      t.html('consoleAgents.setApprovalPolicy')));
  }

  /**
   * What the agent counts as while nobody has assessed its risk: a Security
   * Administrator's to say.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static riskForm(t: Json, agent: Json): string {
    const now = String(agent.unassessedRisk || '');
    const options = ['', 'LOW', 'MEDIUM', 'HIGH', 'refuse'].map(
      function (one: string): string {
        return '<option value="' + one + '"' + (one === now ? ' selected'
          : '') + '>' + (one || t.html('consoleAgents.unassessedDefault')) +
          '</option>';
      }).join('');
    return WebKit.frame(AgentsPage.form(String(agent.id || ''),
      'setUnassessedRisk', '<div class="formrow"><label ' +
        'for="agents-unassessed-risk">' +
        t.html('consoleAgents.unassessedRisk') + '</label><select ' +
        'id="agents-unassessed-risk" name="risk">' + options +
        '</select></div>', t.html('consoleAgents.setUnassessedRisk')));
  }

  /**
   * Whether a person may delegate to the agent directly, or whether it takes
   * a delegation only from another agent (#3676): a Security
   * Administrator's to say. The runtime sends the choice as a boolean.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static onwardForm(t: Json, agent: Json): string {
    const now = agent.onwardOnly === true;
    const options = [[false, 'onwardDirect'], [true, 'onwardOnlyValue']].map(
      function (one: Json[]): string {
        return '<option value="' + String(one[0]) + '"' +
          (one[0] === now ? ' selected' : '') + '>' +
          t.html('consoleAgents.' + one[1]) + '</option>';
      }).join('');
    return WebKit.frame(AgentsPage.form(String(agent.id || ''),
      'setOnwardOnly', '<div class="formrow"><label ' +
        'for="agents-onward-only">' + t.html('consoleAgents.onwardOnly') +
        '</label><select id="agents-onward-only" name="onwardOnly">' +
        options + '</select></div><p>' +
        t.html('consoleAgents.onwardOnlyHelp') + '</p>',
      t.html('consoleAgents.setOnwardOnly')));
  }

  /**
   * The form of the texts and the expiry. An empty one clears it.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static updateForm(t: Json, agent: Json): string {
    const fields = AgentsPage.textRow('agents-name', 'displayName',
      t.html('consoleAgents.displayName'), agent.displayName || '', 256,
      ' data-existing="agents"') +
      AgentsPage.textRow('agents-purpose', 'purpose',
        t.html('consoleAgents.purpose'), agent.purpose || '', 1024) +
      AgentsPage.textRow('agents-description', 'description',
        t.html('consoleAgents.description'),
        agent.description || '', 1024) +
      AgentsPage.textRow('agents-expires', 'expiresAt',
        t.html('consoleAgents.expires'), agent.expiresAt || '', 64);
    return WebKit.frame(AgentsPage.form(String(agent.id || ''), 'update',
      fields, t.html('consoleAgents.update')));
  }

  /**
   * The lifecycle acts. Each posts its own reason.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static acts(t: Json, agent: Json): string {
    const id = String(agent.id || '');
    const reason = (name: string): string => '<label>' +
      t.html('consoleAgents.reason') + ' ' +
      ReasonField.control(name, t, { max: 1024 }) + '</label> ';
    // An end is not made weaker: expired, then revoked, then terminated.
    const ended = ['revoked', 'terminated'].indexOf(agent.lifecycle);
    // One act on a line, with the reason that is its own.
    const act = (name: string, danger?: boolean): string =>
      '<div class="formrow">' + AgentsPage.form(id, name, reason(name),
        t.html('consoleAgents.' + name), danger) + '</div>';
    const buttons = act('activate') + act('suspend') +
      // Lifting a restriction is an act of its own, never a resume.
      (agent.lifecycle === 'restricted' ? act('unrestrict')
        : act('resume') + act('restrict')) +
      (ended >= 0 ? '' : act('expire')) +
      (ended > 0 ? '' : act('revoke', true)) + act('terminate', true);
    return WebKit.frame(buttons);
  }

  /**
   * The credentials recorded on the agent. A missing array is none.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static credentialTable(t: Json, agent: Json): string {
    const esc = WebKit.esc;
    const rows = Array.isArray(agent.credentials) ? agent.credentials : [];
    const body = rows.map(function (cred: Json): string {
      return '<tr><td><code>' + esc(cred.id) + '</code></td><td>' +
        esc(cred.kind) + '</td><td><code>' + (cred.issuer === null ||
          cred.issuer === undefined ? esc(cred.ref) :
          esc(cred.issuer) + (cred.tenant ? '</code> <code>' +
            esc(cred.tenant) : '') + '</code><br><code>' +
          esc(cred.subject)) +
        '</code></td><td>' + t.html('consoleAgents.credentialState',
          { state: String(cred.status || '') }) + '</td><td>' +
        AgentsPage.yesNo(t, cred.usable) + '</td><td>' +
        AgentsPage.yesNo(t, cred.authority) + '</td><td>' +
        esc(cred.rotatedFrom || '—') + '</td></tr>';
    }).join('');
    const empty = '<tr><td colspan="7">' +
      t.html('consoleAgents.noCredentials') + '</td></tr>';
    return '<div class="wide"><table class="grid"><caption>' +
      t.html('consoleAgents.credentials') + '</caption><thead><tr><th>' +
      t.html('consoleAgents.id') + '</th><th>' +
      t.html('consoleAgents.kind') + '</th><th>' +
      t.html('consoleAgents.ref') + '</th><th>' +
      t.html('consoleAgents.status') + '</th><th>' +
      t.html('consoleAgents.usable') + '</th><th>' +
      t.html('consoleAgents.authority') + '</th><th>' +
      t.html('consoleAgents.rotatedFrom') +
      '</th></tr></thead><tbody>' + (body || empty) +
      '</tbody></table></div>';
  }

  /**
   * The attestation digests. The bytes that were hashed are not drawn.
   *
   * @param t - the translator
   * @param agent - the agent
   * @returns the HTML
   */
  static attestationTable(t: Json, agent: Json): string {
    const esc = WebKit.esc;
    const rows = Array.isArray(agent.attestations) ?
      agent.attestations : [];
    const body = rows.map(function (att: Json): string {
      return '<tr><td><code>' + esc(att.id) + '</code></td><td><code>' +
        esc(att.credentialId) + '</code></td><td><code>' +
        esc(att.digest) + '</code></td><td>' +
        esc(WebKit.instantText(att.presentedAt)) +
        '</td><td>' + esc(WebKit.instantText(att.expiresAt)) + '</td><td>' +
        AgentsPage.yesNo(t, att.fresh) + '</td></tr>';
    }).join('');
    const empty = '<tr><td colspan="6">' +
      t.html('consoleAgents.noAttestations') + '</td></tr>';
    return '<div class="wide"><table class="grid"><caption>' +
      t.html('consoleAgents.attestations') +
      '</caption><thead><tr><th>' +
      t.html('consoleAgents.id') + '</th><th>' +
      t.html('consoleAgents.credential') + '</th><th>' +
      t.html('consoleAgents.digest') + '</th><th>' +
      t.html('consoleAgents.presented') + '</th><th>' +
      t.html('consoleAgents.expires') + '</th><th>' +
      t.html('consoleAgents.fresh') + '</th></tr></thead><tbody>' +
      (body || empty) + '</tbody></table></div>';
  }

  /**
   * The agent's newest execution sessions, the ended ones included.
   *
   * @param t - the translator
   * @param sessions - the sessions
   * @returns the HTML
   */
  static sessionTable(t: Json, sessions: Json[]): string {
    const esc = WebKit.esc;
    const rows = sessions.map(function (one: Json): string {
      return '<tr><td><code>' + esc(one.id) + '</code></td><td>' +
        '<a href="/admin/agent-delegations?relationship=' +
        esc(encodeURIComponent(String(one.delegationId || ''))) +
        '"><code>' + esc(one.delegationId) + '</code></a></td><td>' +
        esc(one.audience) + '</td><td>' +
        esc(WebKit.instantText(one.openedAt)) +
        '</td><td>' + esc(WebKit.instantText(one.endedAt || one.expiresAt)) +
        '</td><td>' +
        AgentsPage.yesNo(t, one.live) + '</td></tr>';
    }).join('');
    return '<div class="wide">' +
      '<table class="grid" id="agent-sessions"><caption>' +
      t.html('consoleAgents.sessions') + '</caption><thead><tr>' +
      ['id', 'sessionDelegation', 'sessionFor', 'sessionOpened',
       'sessionEnds', 'usable'].map(function (name: string): string {
        return '<th>' + t.html('consoleAgents.' + name) + '</th>';
      }).join('') + '</tr></thead><tbody>' + (rows ||
        '<tr><td colspan="6">' + t.html('consoleAgents.noSessions') +
        '</td></tr>') + '</tbody></table></div>';
  }

  /**
   * The fields that name an outside platform's workload. The issuer is
   * searched for among the registered platforms; the subject and the tenant
   * are the platform's own words.
   *
   * @param t - the translator
   * @param prefix - the start of the fields' element ids
   * @param token - the issuer's search
   * @param draft - what the form held when a search was pressed, or nothing
   * @param finds - the state's results
   * @returns the HTML
   */
  static pairRows(t: Json, prefix: string, token: string, draft: Json,
                  finds: Json): string {
    return '<div class="fg">' + AgentPeople.cell(t, token,
      t.html('consoleAgents.issuer'), draft.issuer, PAGE, finds, '') +
      '</div>' + AgentsPage.textRow(prefix + '-subject', 'subject',
      t.html('consoleAgents.subject'), draft.subject, 1024) +
      AgentsPage.textRow(prefix + '-tenant', 'tenant',
        t.html('consoleAgents.tenant'), draft.tenant, 1024);
  }

  /**
   * What to ask before a form of this page is sent: the body of the
   * operation that counts the tokens recording an OAuth client would revoke.
   * A rotation asks whatever the kind, which the operation knows.
   *
   * @param fields - the form's fields
   * @returns the body, or null for a form that is sent as it is
   */
  static asksFirst(fields: Json): Json {
    const asked: Json = { id: String(fields.id || ''),
                          ref: String(fields.ref || '') };
    if (fields.action === 'rotateCredential') {
      asked.credential = String(fields.credential || '');
      return asked;
    }
    return fields.action === 'issueCredential' &&
      fields.kind === 'oauth-client' ? asked : null;
  }

  /**
   * The question about a client's tokens. A client that cannot be recorded
   * is not asked about: the form is sent, and the act says why it refuses.
   * Tokens that could not be counted are never read as none.
   *
   * @param t - the translator
   * @param status - the operation's HTTP status, or 0 when none came
   * @param counted - its answer
   * @returns the question, or '' when there is nothing to ask
   */
  static tokensQuestion(t: Json, status: number, counted: Json): string {
    if (status === HttpStatus.NOT_FOUND) {
      return '';
    }
    const known = status === HttpStatus.OK && !!counted &&
      Number.isInteger(counted.tokens) && Number.isInteger(counted.people);
    if (known && !counted.tokens && !counted.more) {
      return '';
    }
    return (known && counted.tokens ?
      t.text(counted.more ? 'consoleAgents.bindTokensMore' :
        'consoleAgents.bindTokens',
      { tokens: counted.tokens, people: counted.people }) :
      t.text('consoleAgents.bindTokensUnknown')) + '\n\n' +
      t.text('consoleAgents.bindTokensAsk');
  }

  /**
   * The forms that record and change a credential. Each posts to the
   * same page as the lifecycle acts. What a client's or a SPIFFE credential
   * refers to is searched for; a certificate's thumbprint is typed.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static credentialForms(t: Json, agent: Json, state?: Json): string {
    const esc = WebKit.esc;
    const finds = (state || {}).finds;
    const held = AgentPeople.draftOf(state, 'issueCredential', 'ref') || {};
    const reference = (token: string, value: unknown): string =>
      '<div class="fg">' + AgentPeople.cell(t, token,
        t.html('consoleAgents.ref'), value, PAGE, finds, '') + '</div>';
    const id = String(agent.id || '');
    const kinds = ['oauth-client', 'certificate', 'spiffe', 'workload'];
    const options = kinds.map(function (kind: string): string {
      return '<option value="' + esc(kind) + '"' +
        (kind === held.kind ? ' selected' : '') + '>' + esc(kind) +
        '</option>';
    }).join('');
    const issue = AgentsPage.form(id, 'issueCredential',
      AgentPeople.defaultButton(t.html('consoleAgents.issueCredential')) +
      '<div class="formrow"><label for="agents-kind">' +
      t.html('consoleAgents.kind') + '</label><select id="agents-kind" ' +
      'name="kind">' + options + '</select></div>' +
      reference('ref', held.ref) +
      AgentsPage.pairRows(t, 'agents', 'issuer', held, finds),
      t.html('consoleAgents.issueCredential'));
    const rows = Array.isArray(agent.credentials) ? agent.credentials : [];
    const each = rows.map(function (cred: Json): string {
      const credId = String(cred.id || '');
      const hidden = '<input type="hidden" name="credential" value="' +
        esc(credId) + '">';
      const buttons = AgentsPage.form(id, 'activateCredential', hidden,
          t.html('consoleAgents.activateCredential')) +
        AgentsPage.form(id, 'suspendCredential', hidden,
          t.html('consoleAgents.suspendCredential')) +
        AgentsPage.form(id, 'revokeCredential', hidden,
          t.html('consoleAgents.revokeCredential'), true);
      // One such form for each credential, so its searches carry its id.
      const token = (cred.kind === 'oauth-client' ? 'client' : cred.kind ===
        'workload' ? 'issuer' : 'spiffe') + '.' + credId;
      const draft = AgentPeople.draftOf(state, 'rotateCredential', token) ||
        {};
      const button = t.html('consoleAgents.rotateCredential');
      const rotate = AgentsPage.form(id, 'rotateCredential', hidden +
        AgentPeople.defaultButton(button) + (cred.kind === 'workload' ?
          AgentsPage.pairRows(t, 'agents-rot-' + credId, token, draft, finds)
          : cred.kind === 'certificate' ?
            AgentsPage.textRow('agents-rot-' + credId, 'ref',
              t.html('consoleAgents.ref'), '', 1024) :
            reference(token, draft.ref)), button);
      let attest = '';
      if (cred.kind === 'spiffe' && cred.status !== 'revoked') {
        attest = AgentsPage.form(id, 'attestWorkload', hidden +
          AgentsPage.textRow('agents-att-' + credId, 'attestation',
            t.html('consoleAgents.attestation'), '', 4096) +
          AgentsPage.textRow('agents-exp-' + credId, 'expiresAt',
            t.html('consoleAgents.expires'), '', 64),
          t.html('consoleAgents.attestWorkload'));
      }
      return '<section><h3><code>' + esc(credId) + '</code></h3>' +
        buttons + rotate + attest + '</section>';
    }).join('');
    return WebKit.frame(issue + each);
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agents`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const lead = WebKit.note(t.html('consoleAgents.lead'));
    if (v.agent) {
      return lead + AgentsPage.detail(t, v.agent, c, v.liveDelegations || [],
                                      v.sessions || [], v.state, v.hosts,
                                      v.schemas || {});
    }
    if (v.found === false) {
      return lead + WebKit.note(t.html('consoleAgents.notFound'));
    }
    return lead + AgentsPage.list(t, v, c);
  }
}

export = AgentsPage;
