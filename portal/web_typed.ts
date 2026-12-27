// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_typed.ts
//
// ---------------------------------------------------------------------------
// WHAT WAS TYPED IN ONE TAB OUTLIVES A LOOK AT ANOTHER (#3272), where the tabs
// are pages of their own (`web_agent_tabs.ts`) and a page is drawn anew.
//
// IN THIS PAGE'S MEMORY ONLY. Nothing is written to the browser's storage, so
// what a person typed is gone with the window (ASVS 5.0.0 14.3.3), which is
// why it may keep text where `common/web_page_state.ts` keeps choices alone. A
// password, a file, a hidden field, and a control named for a secret are
// not kept.
//
// A form gets back only what was typed in THAT form:
// `WebPageState.partsOf()` tells it from every other by all it was drawn with.
// Two requests on one page differ in a hidden id, and the list may have moved.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import WebPageState = require('../common/web_page_state');

type Json = any;

const NEVER = ['password', 'file', 'hidden', 'submit', 'button', 'reset',
               'image'];

/**
 * What was typed in a page's forms. A static utility class.
 */
class Typed {
  // The controls a person changes, in the form's order.
  private static controls(form: Json): Json[] {
    return Array.from((form && form.elements) || []).filter(
      function (el: Json): boolean {
        const auto = String((el.getAttribute &&
          el.getAttribute('autocomplete')) || '');
        return !!el.name && !el.disabled &&
          NEVER.indexOf(String(el.type || '').toLowerCase()) < 0 &&
          !WebPageState.SECRET.test(String(el.name)) &&
          !/password|one-time-code/.test(auto);
      });
  }

  private static stateOf(el: Json): Json {
    if (el.options) {
      return Array.from(el.options).map((one: Json) => !!one.selected);
    }
    return /^(checkbox|radio)$/.test(String(el.type || '')) ? !!el.checked
      : String(el.value);
  }

  // The forms of the page by what each was drawn with; a form that is there
  // twice is nobody's.
  private static forms(doc: Json): Map<string, Json> {
    const out = new Map<string, Json>();
    const forms = doc && doc.querySelectorAll
      ? Array.from(doc.querySelectorAll('.main form[method="post"], ' +
        '.main form[data-typed]')) : [];
    forms.forEach(function (form: Json): void {
      const parts = WebPageState.partsOf(form);
      if (parts) {
        const id = JSON.stringify(parts);
        out.set(id, out.has(id) ? null : form);
      }
    });
    return out;
  }

  /**
   * Keeps what the page's forms hold.
   *
   * @param doc - the document
   * @returns what `put()` takes
   */
  static keep(doc: Json): Json {
    const kept: Json[] = [];
    Typed.forms(doc).forEach(function (form: Json, id: string): void {
      if (form) {
        kept.push({ id: id, states: Typed.controls(form)
          .map(Typed.stateOf) });
      }
    });
    return kept;
  }

  /**
   * Puts it back into the same forms, drawn again.
   *
   * @param doc - the document
   * @param kept - `keep()`'s answer, or nothing
   * @returns whether a form holds something it was not drawn with
   */
  static put(doc: Json, kept: Json): boolean {
    let any = false;
    const forms = kept && kept.length ? Typed.forms(doc) : new Map();
    (kept || []).forEach(function (one: Json): void {
      const form = forms.get(one.id);
      const controls = form ? Typed.controls(form) : [];
      if (!form || controls.length !== one.states.length) {
        return;
      }
      controls.forEach(function (el: Json, n: number): void {
        const was = one.states[n];
        if (JSON.stringify(Typed.stateOf(el)) === JSON.stringify(was)) {
          return;
        }
        any = true;
        if (el.options) {
          Array.from(el.options).forEach(function (o: Json, i: number) {
            o.selected = was[i] === true;
          });
        } else if (typeof was === 'boolean') {
          el.checked = was;
        } else {
          el.value = was;
        }
      });
    });
    return any;
  }
}

export = Typed;
