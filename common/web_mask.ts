// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_mask.ts
//
// ===========================================================================
// A SENSITIVE VALUE DRAWN MASKED, WITH A SHOW CONTROL (ASVS 5.0.0 14.2.6,
// 2026-11-30). The one renderer; `common/sensitive_values.ts` is the mark
// and the carrier, and argues the design.
//
// A surface hands this module the realm's policy once, from its `/me`
// answer (`setPolicy()`), and every renderer that draws a directory value
// by attribute name asks `cell()` for it: a value of an attribute the
// policy names comes back as a masked text — `•••• ••21`, the last two
// characters of a value of six or more, a date wholly masked, every mask
// the same length so it says nothing about the value's — beside a real
// `<button>` reading Show, and the value as the renderer drew it, `hidden`.
// Anything else comes back exactly as the renderer drew it, so a renderer
// with no policy (a test, a surface that never asked) draws as before.
//
// **THE CONTROL IS A BUTTON, so the keyboard reaches it**, labelled with the
// attribute in the reader's language (`browser.mask.*`, every base
// catalog), `aria-expanded` saying whether the value is shown. Pressing it
// again hides the value. A form field wrapped by `cell()` stays in the form
// while hidden, so a Save posts it unchanged.
//
// **THE CONSOLE ASKS FIRST, THE PORTAL DOES NOT.** `install()` takes an
// `onReveal(entry, attribute)` that answers a promise of true or false; the
// console posts its audited Show there and reveals only on true (a
// refusal keeps the value hidden and says so), and the portal, the
// person's own data, passes none and reveals at once.
//
// A `web_` MODULE: it requires nothing and logs nothing; no inline script
// and no inline style (the surfaces' policy has neither).
// ===========================================================================

type Json = any;

// The English of each message, where a translator does not have it.
const ENGLISH: Record<string, string> = {
  'mask.show': 'Show',
  'mask.hide': 'Hide',
  'mask.showLabel': 'Show the value of {name}',
  'mask.hideLabel': 'Hide the value of {name}',
  'mask.masked': 'Hidden. Press Show to see it.',
  'mask.refused': 'The value could not be shown: the reveal was not ' +
    'recorded.'
};

// The catalog namespace the words are in, which every surface loads.
const NAMESPACE = 'browser';

// The mask character, and the fixed shape a masked value takes.
const DOT = '•';
const FULL = DOT + DOT + DOT + DOT + ' ' + DOT + DOT + DOT + DOT;

// What the surface set: whether the realm masks, and which attributes.
let current: { on: boolean; names: Record<string, boolean> } =
  { on: false, names: {} };

/**
 * Masked values and their Show control. A static utility class.
 */
class WebMask {
  static readonly NAMESPACE = NAMESPACE;
  static readonly ENGLISH = ENGLISH;

  /**
   * Escapes a value for HTML text or an attribute.
   *
   * @param value - anything
   * @returns the escaped text
   */
  static esc(value: unknown): string {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Takes the realm's policy, as `/me` answers it as `masking`.
   *
   * @param policy - `{ on, attributes }`, or nothing (masks nothing)
   */
  static setPolicy(policy: Json): void {
    const names: Record<string, boolean> = {};
    const list = policy && Array.isArray(policy.attributes)
      ? policy.attributes : [];
    list.forEach(function (one: unknown): void {
      const key = String(one || '').trim().toLowerCase();
      if (key) {
        names[key] = true;
      }
    });
    current = { on: !!(policy && policy.on === true), names: names };
  }

  /**
   * The policy in force, for a test or a page that reports it.
   *
   * @returns `{ on, attributes }`
   */
  static policy(): { on: boolean; attributes: string[] } {
    return { on: current.on, attributes: Object.keys(current.names).sort() };
  }

  /**
   * Whether a value of an attribute is drawn masked.
   *
   * @param name - the attribute, any case; options such as `;binary` are
   *   ignored
   * @returns true when masking is on and the policy names it
   */
  static masks(name: unknown): boolean {
    if (!current.on) {
      return false;
    }
    const key = String(name === null || name === undefined ? '' : name)
      .trim().toLowerCase().split(';')[0];
    return !!key && current.names[key] === true;
  }

  /**
   * Whether a value reads as a date: `YYYYMMDD`, `YYYY-MM-DD` (with or
   * without a time), or a day, a month and a year with separators.
   *
   * @param value - the value
   * @returns true when it does
   */
  static isDate(value: unknown): boolean {
    const text = String(value === null || value === undefined ? ''
                                                              : value).trim();
    return /^\d{8}(Z|\d{0,6}Z?)?$/.test(text) ||
      /^\d{4}-\d{2}-\d{2}([T ].*)?$/.test(text) ||
      /^\d{1,2}[./-]\d{1,2}[./-]\d{2,4}$/.test(text);
  }

  /**
   * One value, masked: a date or a value of fewer than six letters and
   * digits wholly, anything else with its last two characters kept. Every
   * mask is the same length, so it says nothing about the value's.
   *
   * @param value - the value
   * @returns the mask, '' for an empty value
   */
  static maskText(value: unknown): string {
    const text = String(value === null || value === undefined ? ''
                                                              : value).trim();
    if (!text) {
      return '';
    }
    if (WebMask.isDate(text)) {
      return FULL;
    }
    const alnum = text.replace(/[^0-9A-Za-z]/g, '');
    if (alnum.length < 6) {
      return FULL;
    }
    return DOT + DOT + DOT + DOT + ' ' + DOT + DOT + alnum.slice(-2);
  }

  /**
   * A message in the reader's language, or its English.
   *
   * @param t - the translator, or nothing
   * @param key - the message's key under `browser.`
   * @param params - its parameters
   * @returns the text
   */
  static said(t: Json, key: string, params?: Record<string, string>): string {
    const full = NAMESPACE + '.' + key;
    if (t && typeof t.has === 'function' && typeof t.text === 'function' &&
        t.has(full)) {
      return String(t.text(full, params || {}));
    }
    let text = ENGLISH[key] || key;
    Object.keys(params || {}).forEach(function (name: string): void {
      text = text.split('{' + name + '}').join(String((params || {})[name]));
    });
    return text;
  }

  /**
   * What a renderer draws for an attribute's values: the drawing it made,
   * or — for an attribute the policy masks — that drawing hidden behind a
   * masked text and a Show button.
   *
   * @param name - the attribute
   * @param values - its values as text (what the mask is made from)
   * @param drawn - the renderer's own HTML for them (a value, a list, a
   *   form field), shown on Show
   * @param options - `entry`, the DN or name of the entry the value is on,
   *   which the console's Show records; `t`, the translator; `separator`,
   *   how several masked values are joined (`<br>` by default)
   * @returns the HTML
   */
  static cell(name: unknown, values: unknown[], drawn: string,
              options?: Json): string {
    const list = Array.isArray(values) ? values : [];
    const held = list.filter(function (one: unknown): boolean {
      return String(one === null || one === undefined ? '' : one).trim() !==
        '';
    });
    if (!WebMask.masks(name) || !held.length) {
      return drawn;
    }
    const opts = options || {};
    const t = opts.t;
    const attribute = String(name);
    const masked = held.map(function (one: unknown): string {
      return WebMask.esc(WebMask.maskText(one));
    }).join(opts.separator === undefined ? '<br>' : String(opts.separator));
    return '<span class="sts-masked" data-sts-masked="' +
      WebMask.esc(attribute) + '"' +
      (opts.entry ? ' data-sts-entry="' + WebMask.esc(opts.entry) + '"'
                  : '') + '>' +
      '<span class="sts-mask-text" title="' +
      WebMask.esc(WebMask.said(t, 'mask.masked')) + '">' + masked +
      '</span> <button type="button" class="sts-reveal" ' +
      'data-sts-reveal="show" aria-expanded="false" aria-label="' +
      WebMask.esc(WebMask.said(t, 'mask.showLabel', { name: attribute })) +
      '">' + WebMask.esc(WebMask.said(t, 'mask.show')) + '</button>' +
      '<span class="sts-mask-value" hidden>' + drawn + '</span></span>';
  }

  /**
   * Shows or hides one masked value in place.
   *
   * @param box - the `.sts-masked` element
   * @param show - true to show it
   * @param t - the translator, or nothing
   */
  static toggle(box: Json, show: boolean, t: Json): void {
    const text = box.querySelector('.sts-mask-text');
    const value = box.querySelector('.sts-mask-value');
    const button = box.querySelector('[data-sts-reveal]');
    const name = String(box.getAttribute('data-sts-masked') || '');
    if (text) {
      text.hidden = show;
    }
    if (value) {
      value.hidden = !show;
    }
    if (button) {
      button.setAttribute('data-sts-reveal', show ? 'hide' : 'show');
      button.setAttribute('aria-expanded', show ? 'true' : 'false');
      button.setAttribute('aria-label', WebMask.said(t,
        show ? 'mask.hideLabel' : 'mask.showLabel', { name: name }));
      button.textContent = WebMask.said(t, show ? 'mask.hide' : 'mask.show');
    }
  }

  /**
   * Answers a press on a Show or Hide button: hides at once, and shows
   * once `onReveal` (when given) has said yes.
   *
   * @param env - `{ document }`
   * @param event - the click
   * @param t - the translator, or nothing
   * @param onReveal - `(entry, attribute)` answering a promise of true to
   *   show, or nothing to show at once
   * @returns a promise settled when the press has been answered
   */
  static onPress(env: Json, event: Json, t: Json,
                 onReveal?: (entry: string, attribute: string) =>
                   Promise<boolean>): Promise<void> {
    const target = event && event.target;
    const button = target && typeof target.closest === 'function'
      ? target.closest('[data-sts-reveal]') : null;
    const box = button && typeof button.closest === 'function'
      ? button.closest('.sts-masked') : null;
    if (!box) {
      return Promise.resolve();
    }
    if (typeof event.preventDefault === 'function') {
      event.preventDefault();
    }
    const old = box.querySelector('.sts-mask-error');
    if (old && old.parentNode) {
      old.parentNode.removeChild(old);
    }
    if (button.getAttribute('data-sts-reveal') === 'hide') {
      WebMask.toggle(box, false, t);
      return Promise.resolve();
    }
    if (!onReveal) {
      WebMask.toggle(box, true, t);
      return Promise.resolve();
    }
    const entry = String(box.getAttribute('data-sts-entry') || '');
    const attribute = String(box.getAttribute('data-sts-masked') || '');
    button.disabled = true;
    return Promise.resolve().then(function (): Promise<boolean> {
      return onReveal(entry, attribute);
    }).then(function (ok: boolean): void {
      button.disabled = false;
      if (ok) {
        WebMask.toggle(box, true, t);
        return;
      }
      WebMask.refused(env, box, t);
    }, function (): void {
      // A reveal that could not be recorded is not shown: the value stays
      // hidden and the box says why.
      button.disabled = false;
      WebMask.refused(env, box, t);
    });
  }

  /**
   * Says, beside the button, that a value was not shown.
   *
   * @param env - `{ document }`
   * @param box - the `.sts-masked` element
   * @param t - the translator, or nothing
   */
  static refused(env: Json, box: Json, t: Json): void {
    const doc = env && env.document;
    if (!doc || typeof doc.createElement !== 'function') {
      return;
    }
    const note = doc.createElement('span');
    note.className = 'sts-mask-error';
    note.setAttribute('role', 'alert');
    note.textContent = ' ' + WebMask.said(t, 'mask.refused');
    box.appendChild(note);
  }

  /**
   * Listens for a press on any Show or Hide button in the document, once.
   *
   * @param env - `{ document }`
   * @param translator - answers the translator in force
   * @param onReveal - the console's audited Show, or nothing (the portal)
   */
  static install(env: Json, translator: () => Json,
                 onReveal?: (entry: string, attribute: string) =>
                   Promise<boolean>): void {
    const doc = env && env.document;
    if (!doc || typeof doc.addEventListener !== 'function' ||
        doc.stsMaskInstalled) {
      return;
    }
    doc.stsMaskInstalled = true;
    doc.addEventListener('click', function (event: Json): void {
      WebMask.onPress(env, event, translator ? translator() : null,
                      onReveal);
    }, true);
  }
}

export = WebMask;
