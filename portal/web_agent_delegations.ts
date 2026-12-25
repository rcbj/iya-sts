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
// NOBODY TYPES WHAT AN ADMINISTRATOR SET UP. The person picks the agent by
// its name, and `offerForm()` draws what may be passed to it from the
// answer's `offer`: check boxes in the applications' own words, with what
// happens at each use, and drop-down lists. An agent that is not in the list
// is found by its id (`otherAgent()`). Exact values are in `byHand()` alone,
// folded on the agent's own page, with lists to add what is known from.
//
// Every sentence is a message of the `portalAgents` catalogs. An agent's
// name and id, a scope, an audience and an operation are DATA, drawn as
// they came.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import GroupField = require('./web_group_field');
import AddsField = require('./web_adds_field');
import WebLocalized = require('../common/web_localized');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

// How long a delegation can stand, in the drop-down list.
const DAYS = [1, 7, 30, 90, 365];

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

  // An instant in the reader's language, or as it came.
  private static day(instant: unknown, t: Json): string {
    const at = Date.parse(String(instant || ''));
    return kit.esc(Number.isFinite(at) && t.date ? t.date(at)
      : String(instant || ''));
  }

  // One drop-down list. An option is `[value, label]`, the label HTML.
  private static choice(label: string, name: string, chosen: string,
                        options: string[][]): string {
    return '<p><label>' + label + '<br><select name="' + name + '">' +
      options.map(function (one: string[]): string {
        return '<option value="' + kit.esc(one[0]) + '"' +
          (one[0] === chosen ? ' selected' : '') + '>' + one[1] + '</option>';
      }).join('') + '</select></label></p>';
  }

  // One check box with a line under it.
  private static box(name: string, value: string, label: string,
                     under: string, extra: string): string {
    return '<p><label><input type="checkbox" name="' + name + '" value="' +
      kit.esc(value) + '"' + extra + '> <strong>' + label + '</strong>' +
      '</label>' + (under ? '<br><span class="sub">' + under + '</span>' : '') +
      '</p>';
  }

  /**
   * Which agent: a list of names, or that there is none to pick.
   *
   * @param view - the list's answer; `agents`
   * @param t - the translator
   * @param asked - the agent that was asked for and is not here, or ''
   * @returns the HTML
   */
  static picker(view: Json, t: Json, asked: string): string {
    const say = (name: string, values?: Json): string =>
      t.html('portalAgents.offer.' + name, values);
    const agents: Json[] = (view && view.agents) || [];
    return '<div class="card" id="agent-pick"><h2>' +
      t.html('portalAgents.delegation.grantHeading') + '</h2><p class="sub">' +
      t.html('portalAgents.delegation.grantLead') + '</p>' + (asked
      ? '<div class="err">' + say('unknown', { agent: asked }) + '</div>'
      : '') + (agents.length
      ? '<form method="get" action="' + AgentDelegationPages.LIST + '">' +
        AgentDelegationPages.choice(say('which'), 'agent', '',
          agents.map(function (one: Json): string[] {
            return [one.id, kit.esc(one.name) + (one.purpose &&
              one.purpose !== one.name ? ' — ' + kit.esc(one.purpose) : '')];
          })) + '<p><button type="submit">' + say('next') +
        '</button></p></form>'
      : '<p>' + say('noAgents') + '</p>') +
      AgentDelegationPages.otherAgent(t, !!asked) + '</div>';
  }

  /**
   * What the picked agent may do, in words and boxes.
   *
   * @param view - the list's answer; `offer`, `agents` and `depthLimit`
   * @param t - the translator
   * @returns the HTML
   */
  static offerForm(view: Json, t: Json): string {
    const offer = view.offer;
    const say = (name: string, values?: Json): string =>
      t.html('portalAgents.offer.' + name, values);
    const permissions: Json[] = offer.permissions || [];
    const operations: Json[] = offer.operations || [];
    const others: Json[] = (view.agents || []).filter((one: Json): boolean =>
      one.id !== offer.agent && !(offer.agents || []).some((had: Json) =>
        had.id === one.id));
    // The agents its requests go through act for it in turn. A person is told,
    // and has nothing to look up.
    const between: Json[] = Number(view.depthLimit) > 1
      ? offer.agents || [] : [];
    const head = '<div class="card" id="agent-offer"><h2>' +
      say('heading', { agent: offer.name }) + '</h2>' +
      (offer.purpose && offer.purpose !== offer.name
        ? '<p>' + kit.esc(offer.purpose) + '</p>' : '') +
      '<p><a href="' + AgentDelegationPages.LIST + '">' + say('other') +
      '</a></p>';
    if (!permissions.length) {
      return head + '<p>' + say('nothing') + '</p>' +
        AgentDelegationPages.byHand(view, t) + '</div>';
    }
    const boxes = permissions.map(function (one: Json): string {
      const words = WebLocalized.text(one.descriptions, t) ||
        one.description || one.name;
      return AgentDelegationPages.box('scopes', one.scopes.join(' '),
        kit.esc(words), one.held
          ? say('at', { places: one.at.join(', ') }) : say('notHeld'),
        one.held ? '' : ' disabled');
    }).join('');
    const acts = operations.map(function (one: Json): string {
      return AgentDelegationPages.box('operations', one.name,
        kit.esc(one.name), say('class', { value: one.class }) + ' ' +
          say('asks', { value: one.asks === null ? 'unknown'
            : one.asks ? 'yes' : 'no' }),
        one.class === 'read' ? ' checked' : '');
    }).join('');
    const more = (others.length && Number(view.depthLimit) > 1
        ? '<h4>' + say('passOn') + '</h4>' + others.map(function (one: Json) {
          return AgentDelegationPages.box('delegates', one.id,
            kit.esc(one.name), kit.esc(one.purpose), '');
        }).join('') : '') +
      (offer.sponsored ? '<p><label><input type="checkbox" ' +
        'name="unattended"> ' +
        t.html('portalAgents.delegation.unattended') + '</label><br>' +
        '<span class="sub">' +
        t.html('portalAgents.delegation.unattendedHint') + '</span></p>' : '');
    return head + '<form method="post" action="' +
      AgentDelegationPages.LIST + '" data-array="scopes operations ' +
      'delegates" data-integer="expiresInDays" data-boolean="unattended">' +
      '<input type="hidden" name="agent" value="' + kit.esc(offer.agent) +
      // So that a form with no box checked sends an empty list.
      '"><input type="hidden" name="scopes" value="">' +
      '<input type="hidden" name="operations" value="">' +
      '<input type="hidden" name="delegates" value="' +
      kit.esc(between.map((one: Json) => one.id).join(' ')) + '">' +
      '<h3>' + say('may') + '</h3>' + boxes + '<h3>' + say('how') + '</h3>' +
      (acts || AgentDelegationPages.field(say('howTyped'), 'operations',
        say('howTypedHint'), ' required')) +
      (offer.through.length ? '<p class="sub">' +
        say('through', { places: offer.through.join(', ') }) + '</p>' : '') +
      (between.length ? '<p class="sub">' + say('between', { agents:
        between.map((one: Json) => one.name).join(', ') }) + '</p>' : '') +
      AgentDelegationPages.choice('<strong>' + say('long') + '</strong>',
        'expiresInDays', '30', DAYS.map((one: number) =>
          [String(one), say('days', { n: one })])) +
      AgentDelegationPages.choice('<strong>' + say('ask') + '</strong>',
        'approval', 'none', ['none', 'ciba', 'webauthn'].map((one) =>
          [one, say('askValue', { value: one })])) +
      GroupField.field(offer.groups, offer.backupGroup, t) +
      (more ? '<details><summary>' + say('more') + '</summary>' + more +
        '</details>' : '') +
      '<p><button type="submit">' + say('allow', { agent: offer.name }) +
      '</button></p></form>' + AgentDelegationPages.byHand(view, t) +
      '</div>';
  }

  /**
   * An agent that is not in the list, found by the id its owner gave.
   *
   * @param t - the translator
   * @param open - whether it is unfolded
   * @returns the HTML
   */
  static otherAgent(t: Json, open: boolean): string {
    return '<details id="agent-other"' + (open ? ' open' : '') +
      '><summary>' + t.html('portalAgents.offer.byHand') + '</summary>' +
      '<form method="get" data-typed action="' + AgentDelegationPages.LIST + '">' +
      AgentDelegationPages.field(t.html('portalAgents.delegation.agentId'),
        'agent', t.html('portalAgents.delegation.agentHint'), ' required') +
      '<p><button type="submit">' + t.html('portalAgents.offer.next') +
      '</button></p></form></details>';
  }

  /**
   * The form with exact values, folded: for a value no application of the
   * realm defines, or limits closer than the choices above it. What is known
   * is added from a list.
   *
   * @param view - the list's answer; `offer`, `agents` and `depthLimit`
   * @param t - the translator
   * @returns the HTML
   */
  static byHand(view: Json, t: Json): string {
    const several = t.html('portalAgents.delegation.several');
    const offer = view.offer;
    const limit = Number(view.depthLimit);
    const scopes: string[][] = (offer.permissions || []).filter(
      (one: Json): boolean => one.held).map((one: Json): string[] =>
      [one.scopes.join(' '), WebLocalized.text(one.descriptions, t) ||
        one.description || one.name]);
    const operations: string[][] = (offer.operations || []).map(
      (one: Json): string[] => [one.name, one.name]);
    const agents: string[][] = [];
    (offer.agents || []).concat(view.agents || []).forEach(
      function (one: Json): void {
        if (one.id !== offer.agent &&
            !agents.some((had: string[]) => had[0] === one.id)) {
          agents.push([one.id, one.name]);
        }
      });
    return '<details id="agent-by-hand"><summary>' +
      t.html('portalAgents.offer.details') + '</summary>' +
      '<form method="post" action="' + AgentDelegationPages.LIST +
      '" data-array="scopes audiences resources operations delegates" ' +
      'data-integer="expiresInDays depth" data-boolean="unattended">' +
      '<input type="hidden" name="agent" value="' + kit.esc(offer.agent) +
      '">' +
      AgentDelegationPages.field(t.html('portalAgents.delegation.scopes'),
        'scopes', t.html('portalAgents.delegation.scopesHint'),
        ' required') + AddsField.list('scopes', scopes, t) +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.audiences'), 'audiences',
        t.html('portalAgents.delegation.audiencesHint'), '') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.resources'), 'resources',
        t.html('portalAgents.delegation.resourcesHint'), '') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.operations'), 'operations',
        several, ' required') +
      AddsField.list('operations', operations, t) +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.delegates'), 'delegates',
        t.html('portalAgents.delegation.delegatesHint'), '') +
      AddsField.list('delegates', agents, t) +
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
      GroupField.field(offer.groups, offer.backupGroup, t) +
      '<p><label><input type="checkbox" name="unattended"> ' +
      t.html('portalAgents.delegation.unattended') + '</label><br>' +
      '<span class="sub">' +
      t.html('portalAgents.delegation.unattendedHint') + '</span></p>' +
      '<p><button type="submit">' +
      t.html('portalAgents.delegation.grant') +
      '</button></p></form></details>';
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
        '</th><th>' + t.html('portalAgents.offer.may') +
        '</th><th>' + t.html('portalAgents.delegation.status') +
        '</th><th>' + t.html('portalAgents.delegation.expires') +
        '</th><th></th></tr>' +
        rows.map(function (row: Json): string {
          const href = AgentDelegationPages.ONE +
            kit.queryOf({ id: row.id });
          return '<tr class="agent-row" data-id="' + kit.esc(row.id) +
            '"><td>' + (row.agentName ? kit.esc(row.agentName)
              : AgentDelegationPages.agent('', row.agent)) +
            '</td><td>' + kit.esc((row.allows || row.scopes).join(', ')) +
            '</td><td>' + AgentDelegationPages.status(row.status, t) +
            '</td><td>' + AgentDelegationPages.day(row.expiresAt, t) +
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
      (view && view.offer ? AgentDelegationPages.offerForm(view, t)
        : AgentDelegationPages.picker(view, t,
          String((ctx.query || {}).agent || '')));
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
        return '<tr><td>' + AgentDelegationPages.day(one.at, t) + '</td><td>' +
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
    // An agent by its name, and by its id only where it has none.
    const named = function (name: unknown, id: unknown): string {
      return name ? kit.esc(String(name)) : AgentDelegationPages.agent('', id);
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
        named(row.agentName, row.agent)) +
      AgentDelegationPages.row(label('status'),
        AgentDelegationPages.status(row.status, t)) +
      AgentDelegationPages.row(t.html('portalAgents.offer.may'),
        kit.esc((row.allows || row.scopes).join(', '))) +
      AgentDelegationPages.row(t.html('portalAgents.offer.where'),
        kit.esc((row.places || row.audiences).join(', '))) +
      ((row.delegateNames || []).length ?
        AgentDelegationPages.row(label('delegates'),
          kit.esc(row.delegateNames.join(', '))) : '') +
      AgentDelegationPages.row(label('approval'),
        AgentDelegationPages.approval(row.approval, t) +
        AgentDelegationPages.alsoAsks(row, view, t)) +
      (row.backupApproverGroup ?
        AgentDelegationPages.row(label('backupGroup'),
          kit.esc(GroupField.nameOf(row.backupApproverGroup))) : '') +
      AgentDelegationPages.row(label('expires'),
        AgentDelegationPages.day(row.expiresAt, t)) +
      // Said at once and not only in the details: it acts while nobody looks.
      (row.unattended ? AgentDelegationPages.row(label('unattended'),
        label('unattendedYes')) : '') + '</table>' + acts +
      '<details id="delegation-details"><summary>' +
      t.html('portalAgents.offer.details') + '</summary><table>' +
      AgentDelegationPages.row(label('agent'),
        AgentDelegationPages.agent('', row.agent)) +
      AgentDelegationPages.row(label('scopes'), values(row.scopes)) +
      AgentDelegationPages.row(label('audiences'), values(row.audiences)) +
      AgentDelegationPages.row(label('resources'), values(row.resources)) +
      AgentDelegationPages.row(label('operations'),
        values(row.operations)) +
      AgentDelegationPages.row(label('delegates'), values(row.delegates)) +
      AgentDelegationPages.row(label('depth'), kit.esc(String(row.depth))) +
      AgentDelegationPages.row(label('backupGroup'),
        kit.esc(String(row.backupApproverGroup || '')) ||
          t.html('portalAgents.host.none')) +
      AgentDelegationPages.row(label('unattended'),
        label(row.unattended ? 'unattendedYes' : 'unattendedNo')) +
      '</table></details><h3>' + label('history') + '</h3>' +
      AgentDelegationPages.history(row.history, t) + '<h3>' +
      label('onward') + '</h3>' +
      (onward.length ? '<table><tr><th>' + label('from') + '</th><th>' +
        label('agent') + '</th><th>' + t.html('portalAgents.offer.may') +
        '</th><th>' + label('status') + '</th></tr>' +
        onward.map(function (one: Json): string {
          return '<tr><td>' +
            named(one.byName, one.by) + '</td><td>' +
            named(one.agentName, one.agent) + '</td><td>' +
            kit.esc((one.allows || one.scopes).join(', ')) + '</td><td>' +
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
