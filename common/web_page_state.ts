// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_page_state.ts
//
// ---------------------------------------------------------------------------
// WHAT A PAGE HELD, KEPT ACROSS A SIGN-IN THAT HAS TO LEAVE IT (#508, #2220).
//
// The console has kept its forms' choices in `sessionStorage` across a
// sign-in that leaves the page since #508, and put them back when the page
// is drawn again. A second authorization for a write (#2168) normally
// happens in a window of its own and leaves nothing to keep; only where a
// browser has no `window.open` or no `BroadcastChannel` does the page
// leave for the authorization page. The portal and the reports application
// lost the page's state there as well as the pending change (ASVS 5.0.0
// 3.1.1, #2220). So the console's three functions are here, one copy, with
// `save()` and `take()` around them for any surface:
//
//   * `keepsField()` decides what is kept: CHOICES only — a checkbox, a
//     radio, a select — never a password, a file, a hidden field, a button,
//     anything typed (names and mail are personal data, ASVS 5.0.0 14.3.3)
//     or a control named or marked for a secret;
//   * `save()` writes the forms' choices under a key, with the realm, the
//     page and the person, and never throws;
//   * `take()` reads them once, removes them, and puts them back only for
//     the same realm, page and person within `MAX_AGE_MS`, saying which.
//
// **A CHOICE GOES BACK ONLY INTO THE FORM IT WAS MADE IN (#3028,
// 2026-12-24).** Two forms of one page may have the same address and the same
// boxes, and differ in a hidden id. A form was found by its place, so once the
// list had changed a choice could appear in another form.
// `identityOf()` is a salted SHA-256 over all a form was drawn with, its
// hidden fields among them, and a choice is put back where exactly one form
// has the one kept. The values themselves are not kept. Otherwise it stays
// as the page drew it, and the page says to check. Only what the person
// CHANGED is kept, so the page's language list is not a choice put back.
//
// Nothing that was waiting is sent: the page says so, and the person makes
// the change again.
//
// **WHAT WAS PRESSED IS SAID TOO (#3028, 2026-12-24)**, where the page left
// in the middle of an act: `save()` with `notSent` keeps that, and the words
// on the button. An approval holds no choice to put back, so the page came
// back in silence and looked as if it had been approved. `take()` answers
// `notSent`, naming the button only while the page shows those words
// (the request may have gone, or the language changed), and `keyOf()` is the
// one sentence for every state, of every surface.
//
// A `web_` MODULE: it requires nothing and logs nothing. It runs in a
// browser; a test drives it with stand-ins.
// ---------------------------------------------------------------------------

type Json = any;

/**
 * A page's forms' choices across a redirect. A static utility class.
 */
class WebPageState {
  /**
   * How long what was kept may be put back, in milliseconds.
   */
  static readonly MAX_AGE_MS = 30 * 60 * 1000;

  /**
   * The longest button label a page repeats; a longer one is not named.
   */
  static readonly LABEL_MAX = 60;

  /**
   * A control named so may hold a secret.
   */
  static readonly SECRET = /secret|passw|private|credential|token|otp/i;

  /**
   * The types of a button.
   */
  static readonly BUTTONS = ['submit', 'button', 'reset', 'image'];

  /**
   * The words on a button, as the page shows them.
   *
   * @param el - the button, or null
   * @returns the words, or '' for none or too many
   */
  static labelOf(el: Json): string {
    const words = String((el && el.textContent) || '').replace(/\s+/g, ' ')
      .trim();
    return words.length > WebPageState.LABEL_MAX ? '' : words;
  }

  /**
   * The `browser` catalog's sentence for what `take()` answered.
   *
   * @param done - `take()`'s answer
   * @returns the key, or '' where nothing is to be said
   */
  static keyOf(done: Json): string {
    const state = String((done && done.state) || 'none');
    if (state === 'notSent') {
      return done.act ? 'browser.notSentAct' : 'browser.notSent';
    }
    return ({ other: 'browser.stateOtherPerson',
              restored: 'browser.stateRestored',
              unplaced: 'browser.stateNotRestored' } as Json)[state] || '';
  }

  /**
   * Whether a form control's value may be kept across a sign-in: never a
   * password, a file, a hidden field, a button, or a control named or
   * marked for a secret.
   *
   * @param el - the control
   * @returns true when it is kept
   */
  static keepsField(el: Json): boolean {
    const name = String((el && el.name) || '');
    const type = String((el && el.type) || '').toLowerCase();
    if (!name || el.disabled) {
      return false;
    }
    // WHAT PEOPLE TYPE STAYS OUT OF STORAGE (ASVS 5.0.0 14.3.3): names and mail
    // are personal data, and this survives until the page returns. Choices
    // carry none of it.
    if (['checkbox', 'radio', 'select-one', 'select-multiple']
      .indexOf(type) < 0) {
      return false;
    }
    const auto = el.getAttribute
      ? String(el.getAttribute('autocomplete') || '') : '';
    if (/new-password|current-password|one-time-code/.test(auto) ||
        (el.getAttribute && el.getAttribute('data-sensitive') !== null &&
         el.getAttribute('data-sensitive') !== undefined)) {
      return false;
    }
    return !WebPageState.SECRET.test(name);
  }

  // A form's controls, in order: all but the `csrf_token`, which is the
  // session's and not the form's.
  private static controlsOf(form: Json): Json[] {
    return Array.from((form && form.elements) || []).filter(
      function (el: Json): boolean {
        return String(el.name || '') !== 'csrf_token';
      });
  }

  /**
   * What tells a form from any other: its address, what it is marked with
   * and all it was drawn with. A hidden field and a button count with their
   * value, a box and a list with their values and what was chosen in them,
   * anything typed in with the value it was drawn with, a password or a file
   * by its name.
   *
   * @param form - the form
   * @returns the parts, in the form's order; null for a form drawn with a
   *   secret, which is not to be told from another by it
   */
  static partsOf(form: Json): Json[] | null {
    let secret = false;
    const marks = ['action', 'id', 'data-form', 'data-id', 'data-admin']
      .map(function (name: string): string {
        return String((form && form.getAttribute &&
                       form.getAttribute(name)) || '');
      });
    const parts = WebPageState.controlsOf(form).map(function (el: Json) {
      const name = String(el.name || '');
      const type = String(el.type || '').toLowerCase();
      if (type === 'password' || type === 'file') {
        return [name, type];
      }
      if (type === 'checkbox' || type === 'radio') {
        return [name, type, String(el.value), !!el.defaultChecked];
      }
      if (el.options) {
        return [name, type, Array.from(el.options).map(function (one: Json) {
          return [String(one.value), !!one.defaultSelected];
        })];
      }
      const typed = el.defaultValue !== undefined && type !== 'hidden' &&
        WebPageState.BUTTONS.indexOf(type) < 0;
      const value = String((typed ? el.defaultValue : el.value) || '');
      secret = secret || (!!value && WebPageState.SECRET.test(name));
      return [name, type, value];
    });
    return secret ? null : [marks, parts];
  }

  /**
   * A form's identity, as it may be stored.
   *
   * @param env - the browser's objects; `crypto`
   * @param salt - the record's salt
   * @param form - the form
   * @returns the digest, or '' where the form cannot be told from another
   */
  static async identityOf(env: Json, salt: string,
                          form: Json): Promise<string> {
    const subtle = env && env.crypto && env.crypto.subtle;
    const parts = WebPageState.partsOf(form);
    if (!subtle || !salt || !parts) {
      return '';
    }
    const digest = await subtle.digest('SHA-256', new TextEncoder().encode(
      JSON.stringify([salt, parts])));
    return WebPageState.hex(new Uint8Array(digest));
  }

  // Bytes as text.
  private static hex(bytes: Uint8Array): string {
    return Array.from(bytes, function (one: number): string {
      return ('0' + one.toString(16)).slice(-2);
    }).join('');
  }

  /**
   * The choices a person made in one form: what differs from the page as it
   * was drawn.
   *
   * @param form - the form
   * @returns one row a control: `at`, its place among the form's controls,
   *   and `checked`, or `chosen`, the places of a list's chosen options
   */
  static choicesOf(form: Json): Json[] {
    const rows: Json[] = [];
    WebPageState.controlsOf(form).forEach(function (el: Json, at: number) {
      if (!WebPageState.keepsField(el)) {
        return;
      }
      if (!el.options) {
        if (!!el.checked !== !!el.defaultChecked) {
          rows.push({ at: at, checked: !!el.checked });
        }
        return;
      }
      const chosen: number[] = [];
      const drawn: number[] = [];
      Array.from(el.options).forEach(function (one: Json, i: number) {
        if (one.selected) {
          chosen.push(i);
        }
        if (one.defaultSelected) {
          drawn.push(i);
        }
      });
      if (!drawn.length && !el.multiple && el.options.length) {
        // A list drawn with nothing chosen shows its first.
        drawn.push(0);
      }
      if (chosen.join() !== drawn.join()) {
        rows.push({ at: at, chosen: chosen });
      }
    });
    return rows;
  }

  /**
   * Puts kept choices back into the form they were made in.
   *
   * @param form - the form drawn, of the identity that was kept, so its
   *   controls are the same ones in the same order
   * @param rows - `choicesOf()`'s answer
   * @returns `{ restored, unplaced }`, counts of controls
   */
  static restoreForm(form: Json, rows: Json[]): Json {
    const done = { restored: 0, unplaced: 0 };
    const els = WebPageState.controlsOf(form);
    rows.forEach(function (row: Json) {
      const el = els[row.at];
      if (!el || !WebPageState.keepsField(el)) {
        done.unplaced++;
        return;
      }
      if (row.chosen) {
        Array.from(el.options).forEach(function (one: Json, i: number) {
          one.selected = row.chosen.indexOf(i) >= 0;
        });
      } else {
        el.checked = row.checked;
      }
      done.restored++;
    });
    return done;
  }

  /**
   * Keeps the forms' choices in `sessionStorage`, for after a redirect.
   * Storage refused or full keeps nothing, and the redirect still goes.
   *
   * @param env - the browser's objects: `document`, `sessionStorage`,
   *   `crypto`, and `now` where a test gives one
   * @param key - the storage key
   * @param facts - `{ prefix, path, subject }`: the realm, the page and the
   *   person; with `notSent`, an act was pressed and not sent, `act` the
   *   words on its button, `form` the form it is of, and `part` the
   *   surface's own name for the part of it that was not sent, where the
   *   rest was done
   * @returns whether anything was kept
   */
  static async save(env: Json, key: string, facts: Json): Promise<boolean> {
    const doc = env && env.document;
    if (!facts || !facts.subject || !doc || !doc.querySelectorAll) {
      return false;
    }
    const salt = env.crypto && env.crypto.getRandomValues
      ? WebPageState.hex(env.crypto.getRandomValues(new Uint8Array(16))) : '';
    const forms = Array.from(doc.querySelectorAll('form'));
    const rows = forms.map(WebPageState.choicesOf);
    const kept: Json[] = [];
    if (rows.some(function (fields: Json[]): boolean {
      return fields.length > 0;
    })) {
      const ids: string[] = [];
      for (const form of forms) {
        ids.push(await WebPageState.identityOf(env, salt, form));
      }
      rows.forEach(function (fields: Json[], i: number) {
        if (fields.length) {
          // One of two that are the same has no identity, also where the
          // other has gone when the page is back.
          const alone = ids.indexOf(ids[i]) === ids.lastIndexOf(ids[i]);
          kept.push({ identity: alone ? ids[i] : '', fields: fields });
        }
      });
    }
    const record: Json = {
      prefix: facts.prefix, path: facts.path, subject: facts.subject,
      at: env.now ? env.now() : Date.now(), salt: salt, forms: kept };
    if (facts.notSent) {
      record.notSent = true;
      record.act = String(facts.act || '');
      record.part = String(facts.part || '');
      record.pressed = facts.form
        ? await WebPageState.identityOf(env, salt, facts.form) : '';
    }
    try {
      env.sessionStorage.setItem(key, JSON.stringify(record));
    } catch {
      // NO ROOM, or storage refused: the page comes back without what it
      // held, as it did before.
      return false;
    }
    return true;
  }

  /**
   * After a sign-in that left the page: reads what was kept once, removes
   * it, and puts it back for the same realm, page and person.
   *
   * @param env - the browser's objects: `document`, `sessionStorage`,
   *   `crypto`, `now`
   * @param key - the storage key
   * @param facts - `{ prefix, path, subject }` of the page now drawn
   * @returns `{ state, restored, unplaced }`: `state` is `none` (nothing
   *   for this page), `other` (another person signed in), `restored`
   *   (every choice was put back), `unplaced` (some was not), or `notSent`
   *   (an act was not sent, and not every choice, or none, was put back),
   *   which has `act`, the words of a button the page shows, or ''. Where
   *   an act was not sent, `form` is the one form it was pressed on, or
   *   null, and `part` the part of it that was not sent, where one was kept
   */
  static async take(env: Json, key: string, facts: Json): Promise<Json> {
    const none = { state: 'none', restored: 0, unplaced: 0 };
    let saved: Json = null;
    try {
      saved = JSON.parse(env.sessionStorage.getItem(key) || 'null');
      env.sessionStorage.removeItem(key);
    } catch {
      // Not JSON, or storage refused: nothing this page kept.
      saved = null;
    }
    const now = env && env.now ? env.now() : Date.now();
    if (!saved || !facts || saved.prefix !== facts.prefix ||
        saved.path !== facts.path ||
        now - Number(saved.at || 0) > WebPageState.MAX_AGE_MS) {
      return none;
    }
    const kept: Json[] = saved.forms || [];
    if (!saved.subject || saved.subject !== facts.subject) {
      // Another person is not told what the one before pressed, and without
      // choices there is nothing to say.
      return kept.length ? { state: 'other', restored: 0, unplaced: 0 }
                         : none;
    }
    const doc = env.document;
    const done: Json = await WebPageState.putBack(env, saved);
    if (saved.notSent) {
      done.form = await WebPageState.formOf(env, saved);
    }
    if (saved.part) {
      done.part = String(saved.part);
    }
    if (saved.notSent && (done.unplaced || !done.restored)) {
      const buttons = doc && doc.querySelectorAll
        ? doc.querySelectorAll('button') : [];
      let shown = '';
      for (let i = 0; i < buttons.length && !shown; i++) {
        const words = WebPageState.labelOf(buttons[i]);
        shown = words === saved.act ? words : '';
      }
      return Object.assign({ state: 'notSent', act: shown }, done);
    }
    return Object.assign({ state: done.unplaced ? 'unplaced'
      : (done.restored ? 'restored' : 'none') }, done);
  }

  // The one form drawn that is the form an act was pressed on, or null.
  private static async formOf(env: Json, saved: Json): Promise<Json> {
    const doc = env.document;
    const forms = saved.pressed && doc && doc.querySelectorAll
      ? doc.querySelectorAll('form') : [];
    const found: Json[] = [];
    for (let i = 0; i < forms.length; i++) {
      if (await WebPageState.identityOf(env, saved.salt, forms[i]) ===
          saved.pressed) {
        found.push(forms[i]);
      }
    }
    return found.length === 1 ? found[0] : null;
  }

  // Puts each kept form's choices back where one form drawn is that form.
  private static async putBack(env: Json, saved: Json): Promise<Json> {
    const out = { restored: 0, unplaced: 0 };
    const kept: Json[] = saved.forms || [];
    const doc = env.document;
    if (!kept.length || !doc || !doc.querySelectorAll) {
      return out;
    }
    const forms = doc.querySelectorAll('form');
    const drawn: Json = {};
    for (let i = 0; i < forms.length; i++) {
      const id = await WebPageState.identityOf(env, saved.salt, forms[i]);
      (drawn[id] = drawn[id] || []).push(forms[i]);
    }
    kept.forEach(function (one: Json) {
      const found = drawn[one.identity] || [];
      if (!one.identity || found.length !== 1) {
        out.unplaced += one.fields.length;
        return;
      }
      const done = WebPageState.restoreForm(found[0], one.fields);
      out.restored += done.restored;
      out.unplaced += done.unplaced;
    });
    return out;
  }
}

export = WebPageState;
