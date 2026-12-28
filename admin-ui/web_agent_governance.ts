// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_governance.ts
//
// ---------------------------------------------------------------------------
// WHO ANSWERS FOR AN AGENT AND WHAT STOPS IT (#3028, section 23): the part
// of one agent's page after its table, and the accountability record at
// `/admin/agent-accountability`, both drawn in the browser.
//
// EACH FORM SENDS ONLY WHAT IT DRAWS. An update leaves out what it does not
// change, so a form that sent an empty owner would be refused and one that
// sent an empty never list would clear it. A list is drawn as a box for each
// value and two empty ones; an empty box is no value (`agents_api.ts`).
//
// THE DRILL SAYS WHAT IT DOES BEFORE ITS BUTTON: it stops a live agent.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');
import AgentPeople = require('./web_agent_people');

type Json = any;

const PAGE = '/admin/agents';

const LEVELS = ['', 'autonomous', 'semiAutonomous', 'supervised'];

const LISTS = ['forbiddenOperations', 'forbiddenResources',
  'operationClasses', 'pauseConditions', 'pauseRules'];

// Those of them that name something, which is searched for. The other two are
// sentences and rules, in the words `agent_pause_rules.ts` gives.
const NAMED = ['forbiddenOperations', 'forbiddenResources',
  'operationClasses'];

const RECORD = '/admin/agent-accountability';

/**
 * The governance of an agent, and the accountability record.
 */
class AgentGovernancePage {
  // A text of this page's.
  private static word(t: Json, name: string, args?: Json): string {
    return t.html('consoleAgents.governance.' + name, args);
  }

  /**
   * One act's form, of the page every agent act is posted to.
   *
   * @param id - the agent
   * @param action - the operation's last segment
   * @param fields - the HTML of its fields
   * @param button - the button's HTML label
   * @param danger - whether it is destructive
   * @returns the HTML
   */
  static form(id: string, action: string, fields: string, button: string,
              danger?: boolean): string {
    const esc = WebKit.esc;
    return '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      '<input type="hidden" name="id" value="' + esc(id) + '">' + fields +
      '<button type="submit"' + (danger ? ' class="danger"' : '') + '>' +
      button + '</button></form>';
  }

  // A labelled input of a type, with whatever else its tag carries.
  private static input(name: string, label: string, value: unknown,
      more: string): string {
    const esc = WebKit.esc;
    const id = 'agents-gov-' + name;
    return '<div class="formrow"><label for="' + id + '">' + label +
      '</label><input id="' + id + '" name="' + name + '" ' + more +
      ' value="' + esc(String(value === null || value === undefined ? ''
        : value)) + '"></div>';
  }

  // One row of a definition table; a list has a line for each value.
  private static row(label: string, value: unknown): string {
    const texts = ([] as unknown[]).concat(value as Json || [])
      .map(String).filter(Boolean);
    return '<tr><th>' + label + '</th><td>' +
      (texts.length ? texts.map(WebKit.esc).join('<br>') : '—') +
      '</td></tr>';
  }

  /**
   * The rows of an agent's governance.
   *
   * @param t - the translator
   * @param agent - the agent's view
   * @returns the HTML
   */
  static table(t: Json, agent: Json): string {
    const word = (name: string, args?: Json): string =>
      AgentGovernancePage.word(t, name, args);
    const row = AgentGovernancePage.row;
    const offer = agent.sponsorOffer;
    const review = agent.review || {};
    const last = review.last;
    const drill = agent.lastDrill;
    return '<div class="wide"><table class="grid"><caption>' + word('heading') +
      '</caption><tbody>' +
      row(word('validFrom'), agent.validFrom &&
        WebKit.instantText(agent.validFrom)) +
      '<tr><th>' + word('autonomyLevel') + '</th><td>' +
      (agent.autonomyLevel ? word('level', { value: agent.autonomyLevel })
        : '—') + '</td></tr>' +
      row(word('deputy'), agent.deputy) +
      row(word('operators'), agent.operators) +
      '<tr><th>' + word('sponsorOffer') + '</th><td>' + (offer
        ? word('offer', { value: String(offer.state || ''),
          to: String(offer.to || ''),
          at: WebKit.instantText(offer.at) }) : '—') +
      '</td></tr>' +
      LISTS.map((name) => row(word(name), agent[name])).join('') +
      '<tr><th>' + word('review') + '</th><td>' +
      (review.due ? word(review.overdue ? 'overdue' : 'due',
        { at: WebKit.instantText(review.due) }) : word('noReview')) +
      (last && last.at ? '<br>' + word('lastReview', {
        value: String(last.answer || ''), at: WebKit.instantText(last.at),
        by: String(last.by || '') }) : '') + '</td></tr>' +
      '<tr><th>' + word('drill') + '</th><td>' + (drill
        ? word('lastDrill', { value: String(drill.state || ''),
          at: WebKit.instantText(drill.at), by: String(drill.by || '') }) +
          (drill.longestMs === null || drill.longestMs === undefined ? ''
            : '<br>' + word('drillLongest',
              { count: Number(drill.longestMs) })) : '—') +
      '</td></tr></tbody></table></div>';
  }

  /**
   * The forms that change an agent's governance.
   *
   * @param t - the translator
   * @param agent - the agent's view
   * @param live - its live delegations, which a review answers for
   * @param state - optional; the page's state after a search
   * @returns `change`, `offer`, `quarantine`, `review` and `drill`, each as
   *   HTML
   */
  static forms(t: Json, agent: Json, live: Json[],
               state?: Json): Record<string, string> {
    const word = (name: string, args?: Json): string =>
      AgentGovernancePage.word(t, name, args);
    const esc = WebKit.esc;
    const id = String(agent.id || '');
    const input = AgentGovernancePage.input;
    const form = AgentGovernancePage.form;
    const text = 'type="text" size="32" maxlength="1024"';
    const finds = (state || {}).finds;
    const offered = AgentPeople.draftOf(state, 'askSponsor', 'offer');
    const button = t.html('consoleAgents.update');
    // What the form held when a search was pressed, or else the agent's.
    const now = AgentPeople.draftOf(state, 'update', NAMED[0]) ||
      Object.assign({}, agent,
                    { reviewEveryDays: (agent.review || {}).everyDays });
    const level = String(now.autonomyLevel || '');
    const texts = (name: string): string[] => ([] as unknown[])
      .concat(now[name] || []).map(String).filter(Boolean);
    const rules = AgentPeople.defaultButton(button) +
      input('validFrom', word('validFrom'), now.validFrom,
      'type="text" size="32" maxlength="64"') +
      '<div class="formrow"><label for="agents-gov-level">' +
      word('autonomyLevel') + '</label><select id="agents-gov-level" ' +
      'name="autonomyLevel">' + LEVELS.map((one) => '<option value="' +
        esc(one) + '"' + (one === level ? ' selected' : '') + '>' +
        (one ? word('level', { value: one }) : word('noLevel')) +
        '</option>').join('') + '</select></div>' +
      input('reviewEveryDays', word('everyDays'),
        now.reviewEveryDays || 0,
        'type="number" min="0" max="3650"') +
      '<div class="fg">' + NAMED.map((name) => AgentPeople.cell(t, name,
        word(name), texts(name), PAGE, finds, '')).join('') + '</div>' +
      LISTS.filter((name) => NAMED.indexOf(name) < 0).map((name) =>
        '<fieldset><legend>' + word(name) + '</legend>' +
        texts(name).concat(['', '']).map((value: string) =>
          '<input type="text" name="' + name + '" size="32" ' +
          'maxlength="1024" aria-label="' + word(name) + '" value="' +
          esc(value) + '">').join(' ') + '</fieldset>').join('');
    const reason = (act: string): string => '<div class="formrow"><label ' +
      'for="agents-gov-reason">' + t.html('consoleAgents.reason') +
      '</label>' + ReasonField.control(act, t, { id: 'agents-gov-reason',
                                                 max: 1024 }) + '</div>';
    const answers = live.map((one) => '<div class="formrow"><label for="' +
      'agents-gov-' + esc(one.id) + '"><code>' + esc(one.id) + '</code> ' +
      esc(one.delegator) + ': ' + esc((one.operations || []).join(', ')) +
      '</label><select id="agents-gov-' + esc(one.id) +
      '" name="delegations">' + ['confirm', 'end'].map((answer) =>
        '<option value="' + esc(JSON.stringify({ id: one.id,
          answer: answer })) + '">' + word('answer', { value: answer }) +
        '</option>').join('') + '</select></div>').join('');
    return { change: WebKit.frame('<h3>' + word('change') + '</h3>' +
      WebKit.note(word('changeNote')) + form(id, 'update', rules,
        button)),
      offer: WebKit.frame('<h3>' + word('sponsorOffer') + '</h3>' +
        WebKit.note(word('askNote')) + form(id, 'askSponsor',
          AgentPeople.defaultButton(word('ask')) + '<div class="fg">' +
          AgentPeople.cell(t, 'offer', t.html('consoleAgents.sponsor'),
            offered ? AgentPeople.held(offered, 'offer') : '', PAGE, finds) +
          '</div>', word('ask'))),
      quarantine: WebKit.frame('<h3>' + word('quarantine') + '</h3>' +
        WebKit.note(word('quarantineNote')) +
        (agent.lifecycle === 'quarantined'
          ? form(id, 'releaseQuarantine', reason('releaseQuarantine'),
                 word('release'))
          : form(id, 'quarantine', reason('quarantine'),
                 word('quarantine'), true))),
      review: WebKit.frame('<h3>' + word('review') + '</h3>' +
        WebKit.note(word('reviewNote')) + form(id, 'review', answers +
          '<div class="formrow"><label for="agents-gov-answer">' +
          word('agentAnswer') + '</label><select id="agents-gov-answer" ' +
          'name="answer">' + ['confirm', 'narrow', 'end'].map((answer) =>
            '<option value="' + answer + '">' + word('answer',
              { value: answer }) + '</option>').join('') +
          '</select></div>' + input('note', word('note'), '', text),
        word('record'))),
      drill: WebKit.frame('<h3>' + word('drill') + '</h3>' +
        WebKit.warn(word('drillWarning')) + form(id, 'runDrill',
          input('seconds', word('seconds'), 5,
                'type="number" min="0" max="30"'), word('runDrill'), true)) };
  }

  /**
   * The link that saves an agent's audit trail. The runtime fetches it with
   * the console's token.
   *
   * @param t - the translator
   * @param id - the agent
   * @returns the HTML
   */
  static trail(t: Json, id: string): string {
    return WebKit.note(AgentGovernancePage.word(t, 'trailNote') +
      ' <a href="/admin-api/agent-audit-trail?agent=' +
      WebKit.esc(encodeURIComponent(id)) + '" download>' +
      AgentGovernancePage.word(t, 'trail') + '</a>');
  }

  /**
   * One agent of the record.
   *
   * @param t - the translator
   * @param row - the agent's row
   * @returns the HTML
   */
  static recordRow(t: Json, row: Json): string {
    const esc = WebKit.esc;
    const cell = (value: unknown): string => {
      const texts = ([] as unknown[]).concat(value as Json || [])
        .map(String).filter(Boolean);
      return '<td>' + (texts.length ? texts.map(esc).join('<br>') : '—') +
        '</td>';
    };
    const reach: Json[] = row.reach || [];
    return '<tr><td><a href="' + PAGE + '?agent=' +
      esc(encodeURIComponent(String(row.id || ''))) + '">' +
      esc(row.name || row.id) + '</a></td><td>' +
      t.html('consoleAgents.state', { state: String(row.state || '') }) +
      '</td>' + cell(row.owner) + cell(row.deputy) + cell(row.sponsor) +
      cell(([] as string[]).concat(...reach.map((one) =>
        one.operations || []))) +
      cell(([] as string[]).concat(...reach.map((one) =>
        one.approvers || []))) + cell(row.never) +
      cell((row.pauseConditions || []).concat(row.pauseRules || [])) +
      '<td>' + AgentGovernancePage.word(t, row.signed ? 'rowSigned'
        : 'rowChanged') + '</td></tr>';
  }

  /**
   * The accountability record.
   *
   * @param view - `GET /admin-api/agent-accountability`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const word = (name: string, args?: Json): string =>
      AgentGovernancePage.word(t, name, args);
    const record = v.record;
    const check = v.check;
    const rows: Json[] = v.rows || [];
    const nav = WebKit.pageNavPair(RECORD, {}, v.paging || { pages: 1 }, t);
    const heads = [t.html('consoleAgents.displayName'),
      t.html('consoleAgents.lifecycle'), t.html('consoleAgents.owner'),
      word('deputy'), t.html('consoleAgents.sponsor'), word('operations'),
      word('approvers'), word('forbiddenOperations'), word('pauseRules'),
      word('signed')];
    return WebKit.note(word('recordLead')) + WebKit.frame(
      '<p>' + (record ? (record.valid ? word('signedBy', {
        by: String(record.signer || ''),
        at: WebKit.instantText(record.signedAt)
      }) : word('unverifiable')) : word('unsigned')) + '</p><p>' + (check
        ? word('checked', { value: String(check.state || '') })
        : '<a href="' + RECORD + '?check=true">' + word('check') + '</a>') +
      '</p>') + WebKit.frame(nav.head + '<div class="wide">' +
      '<table class="grid"><caption>' +
      word('recordHeading') + '</caption><thead><tr>' +
      heads.map((one) => '<th>' + one + '</th>').join('') +
      '</tr></thead><tbody>' + (rows.length ? rows.map((row) =>
        AgentGovernancePage.recordRow(t, row)).join('') : '<tr><td ' +
        'colspan="' + heads.length + '">' + t.html('consoleAgents.empty') +
        '</td></tr>') + '</tbody></table></div>' + nav.foot);
  }
}

export = AgentGovernancePage;
