// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_group_field.ts
//
// ---------------------------------------------------------------------------
// THE GROUP THAT IS ASKED IN A PERSON'S PLACE (#3322), on the portal's agent
// pages: a list of the groups the person is in, with the one they named the
// last time already chosen, and a search under it for any other group. One
// that is found is put into the list and chosen there, by its name. Nobody
// types a distinguished name.
//
// The search is `/portal/delegate`'s own (`web_delegate.ts`, `Search`), asked
// of `GET /account-api/agent-delegations/groups`. The search box has no name,
// so it is never sent.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import DelegatePages = require('./web_delegate');
import WebSafeDom = require('../common/web_safe_dom');
import HttpStatus = require('../common/http_status');

type Json = any;

const OPERATION = '/account-api/agent-delegations/groups';

/** How long without a keystroke before it asks, in milliseconds. */
const IDLE_MS = 700;

/**
 * A field that takes a group. A static utility class.
 */
class GroupField {
  /**
   * A group's name out of its distinguished name, for a row that holds no
   * more than that.
   *
   * @param dn - the distinguished name
   * @returns the value of its first part, or the whole where it has none
   */
  static nameOf(dn: unknown): string {
    const text = String(dn || '');
    const first = /^[^=,]+=((?:\\.|[^\\,+])*)/.exec(text);
    return first ? first[1].replace(/\\([^0-9a-fA-F])/g, '$1') : text;
  }

  /**
   * The list, the search under it, and the place its answers are drawn.
   *
   * @param groups - the person's own groups, `{ cn, dn }`
   * @param chosen - the DN to start with, or ''
   * @param t - the translator
   * @returns the HTML
   */
  static field(groups: Json[], chosen: string, t: Json): string {
    const same = (one: Json): boolean =>
      String(one.dn).toLowerCase() === chosen.toLowerCase();
    const list = (chosen && !groups.some(same)
      ? [{ cn: GroupField.nameOf(chosen), dn: chosen }] : []).concat(groups);
    return '<div data-groups><p><label><strong>' +
      t.html('portalAgents.offer.backup') + '</strong><br>' +
      '<select name="backupApproverGroup"><option value="">' +
      t.html('portalAgents.offer.nobody') + '</option>' +
      list.map(function (one: Json): string {
        return '<option value="' + kit.esc(one.dn) + '"' +
          (chosen && same(one) ? ' selected' : '') + '>' + kit.esc(one.cn) +
          '</option>';
      }).join('') + '</select></label><br><span class="sub">' +
      t.html('portalAgents.delegation.backupGroupHint') + '</span></p>' +
      '<p><label>' + t.html('portalAgents.groups.find') +
      '<br><input type="text" size="40" maxlength="256" autocomplete="off" ' +
      'spellcheck="false"></label><br><span class="sub">' +
      t.html('portalAgents.groups.hint') + '</span></p>' +
      '<div data-groups-found aria-live="polite"></div></div>';
  }

  /**
   * One answer: a refusal, no group, or the groups with a button each.
   *
   * @param q - the text asked for
   * @param answer - `{ status, json }`
   * @param t - the translator
   * @returns the HTML
   */
  static results(q: string, answer: Json, t: Json): string {
    const json = (answer && answer.json) || {};
    if (!answer || answer.status !== HttpStatus.OK) {
      return '<div class="err">' + kit.esc((json.errors || []).join(' ') ||
        t.text('portalAgents.groups.failed')) + '</div>';
    }
    const groups: Json[] = Array.isArray(json.groups) ? json.groups : [];
    if (!groups.length) {
      return '<p>' + t.html('portalAgents.groups.none', { q: q }) + '</p>';
    }
    return '<table>' + groups.map(function (one: Json): string {
      return '<tr><td title="' + kit.esc(one.dn) + '">' + kit.esc(one.cn) +
        '</td><td><button type="button" data-group="' + kit.esc(one.dn) +
        '" data-name="' + kit.esc(one.cn) + '">' +
        t.html('portalAgents.people.choose') + '</button></td></tr>';
    }).join('') + '</table>' + (json.more ? '<p class="sub">' +
      t.html('portalAgents.groups.more') + '</p>' : '');
  }

  /**
   * Chooses a group in the list, and puts it there first where it is not.
   *
   * @param doc - the document
   * @param select - the list
   * @param dn - the group
   * @param name - its name
   */
  static choose(doc: Json, select: Json, dn: string, name: string): void {
    const held = Array.prototype.some.call(select.options, (one: Json) =>
      one.value === dn);
    if (!held) {
      const option = doc.createElement('option');
      option.value = dn;
      option.textContent = name;
      select.appendChild(option);
    }
    select.value = dn;
  }

  /**
   * Wires every such field of a drawn page.
   *
   * @param doc - the document
   * @param win - the window, for its timers
   * @param ask - asks the operation for a path (`{ status, json }`, or null)
   * @param t - the translator
   * @returns how many fields were wired
   */
  static wire(doc: Json, win: Json, ask: (path: string) => Promise<Json>,
              t: Json): number {
    const fields: Json[] = doc && doc.querySelectorAll
      ? Array.prototype.slice.call(doc.querySelectorAll('[data-groups]')) : [];
    fields.forEach(function (field: Json): void {
      const input = field.querySelector('input');
      const select = field.querySelector('select');
      const out = field.querySelector('[data-groups-found]');
      const search = new DelegatePages.Search(
        function (q: string): Promise<Json> {
          return ask(OPERATION + '?q=' + encodeURIComponent(q));
        },
        function (q: string, answer: Json): void {
          WebSafeDom.render(out,
            answer ? GroupField.results(q, answer, t) : '');
        },
        { set: (fn: () => void, ms: number): unknown =>
          win.setTimeout(fn, ms),
        clear: (handle: unknown): void => win.clearTimeout(handle) },
        IDLE_MS);
      input.addEventListener('input', function (): void {
        search.typed(String(input.value || ''));
      });
      // Enter here searches; it does not send the form around it.
      input.addEventListener('keydown', function (event: Json): void {
        if (event.key === 'Enter') {
          event.preventDefault();
        }
      });
      out.addEventListener('click', function (event: Json): void {
        const at = event.target && event.target.closest &&
          event.target.closest('[data-group]');
        if (at) {
          GroupField.choose(doc, select, at.getAttribute('data-group'),
                            at.getAttribute('data-name'));
          input.value = '';
          search.typed('');
          select.focus();
        }
      });
    });
    return fields.length;
  }
}

export = GroupField;
