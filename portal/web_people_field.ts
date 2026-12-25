// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_people_field.ts
//
// ---------------------------------------------------------------------------
// A FIELD THAT TAKES A PERSON (#3322), on the portal's agent pages. It is a
// text field that searches as somebody types: the people found are listed
// under it, and one is chosen with a button. What is chosen is a username in
// the field, so a form is sent as it always was, and a username that is typed
// out works too.
//
// The search is `/portal/delegate`'s own (`web_delegate.ts`, `Search`), asked
// of `GET /account-api/agent-people`.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import DelegatePages = require('./web_delegate');
import WebSafeDom = require('../common/web_safe_dom');
import HttpStatus = require('../common/http_status');

type Json = any;

const OPERATION = '/account-api/agent-people';

/** How long without a keystroke before it asks, in milliseconds. */
const IDLE_MS = 700;

/**
 * A field that finds people. A static utility class.
 */
class PeopleField {
  /**
   * The field, and the place its answers are drawn.
   *
   * @param label - the label, already HTML
   * @param name - the field's name
   * @param t - the translator
   * @returns the HTML
   */
  static field(label: string, name: string, t: Json): string {
    return '<div data-people><p><label>' + label +
      '<br><input type="text" name="' + kit.esc(name) + '" size="40" ' +
      'maxlength="1024" autocomplete="off" spellcheck="false" required>' +
      '</label></p><p class="sub">' + t.html('portalAgents.people.hint') +
      '</p><div data-people-found aria-live="polite"></div></div>';
  }

  /**
   * One answer: a refusal, nobody, or the people with a button each.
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
        t.text('portalAgents.people.failed')) + '</div>';
    }
    const people: Json[] = Array.isArray(json.people) ? json.people : [];
    if (!people.length) {
      return '<p>' + t.html('portalDelegate.searchNone', { q: q }) + '</p>';
    }
    return '<table><tr><th>' + t.html('portalDelegate.colCn') +
      '</th><th>' + t.html('portalDelegate.colUid') + '</th><th></th></tr>' +
      people.map(function (one: Json): string {
        return '<tr><td>' + kit.esc(one.cn) + '</td><td>' +
          kit.esc(one.uid) + '</td><td><button type="button" data-person="' +
          kit.esc(one.uid) + '">' + t.html('portalAgents.people.choose') +
          '</button></td></tr>';
      }).join('') + '</table>' + (json.more ? '<p class="sub">' +
        t.html('portalDelegate.searchMore') + '</p>' : '');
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
      ? Array.prototype.slice.call(doc.querySelectorAll('[data-people]')) : [];
    fields.forEach(function (field: Json): void {
      const input = field.querySelector('input');
      const out = field.querySelector('[data-people-found]');
      const search = new DelegatePages.Search(
        function (q: string): Promise<Json> {
          return ask(OPERATION + '?q=' + encodeURIComponent(q));
        },
        function (q: string, answer: Json): void {
          WebSafeDom.render(out,
            answer ? PeopleField.results(q, answer, t) : '');
        },
        { set: (fn: () => void, ms: number): unknown =>
          win.setTimeout(fn, ms),
        clear: (handle: unknown): void => win.clearTimeout(handle) },
        IDLE_MS);
      input.addEventListener('input', function (): void {
        search.typed(String(input.value || ''));
      });
      out.addEventListener('click', function (event: Json): void {
        const at = event.target && event.target.closest &&
          event.target.closest('[data-person]');
        if (at) {
          input.value = at.getAttribute('data-person');
          // An answer that is still on its way is about what was typed.
          search.typed('');
          input.focus();
        }
      });
    });
    return fields.length;
  }
}

export = PeopleField;
