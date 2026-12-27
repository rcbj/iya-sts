// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_adds_field.ts
//
// ---------------------------------------------------------------------------
// A TEXT FIELD THAT TAKES SEVERAL VALUES, WITH A LIST TO ADD THEM FROM
// (#3322), on the portal's agent pages. The list shows each value in words;
// choosing one writes the value into the field, and the words of what the field
// holds stand under it, since an id says nothing to a person. The field is
// sent as it always was, and a value the list does not have can still be
// typed.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;

/**
 * A text field with a list to add values from. A static utility class.
 */
class AddsField {
  /**
   * The list, for a field that is drawn already.
   *
   * @param name - the name of the field, in the same form
   * @param options - `[value, words]` of each; a value may hold several,
   *   separated by spaces
   * @param t - the translator
   * @returns the HTML, or '' when there is nothing to add
   */
  static list(name: string, options: string[][], t: Json): string {
    if (!options.length) {
      return '';
    }
    return '<p><label>' + t.html('portalAgents.offer.add') +
      '<br><select data-adds="' + kit.esc(name) + '"><option value="">' +
      t.html('portalAgents.offer.addChoose') + '</option>' +
      options.map(function (one: string[]): string {
        return '<option value="' + kit.esc(one[0]) + '">' +
          kit.esc(one[1]) + '</option>';
      }).join('') + '</select></label><br><span class="sub" ' +
      'data-adds-named aria-live="polite"></span></p>';
  }

  /**
   * The text of a field with values added, each of them once.
   *
   * @param text - what the field holds
   * @param added - the values, separated by spaces
   * @returns the text
   */
  static added(text: unknown, added: string): string {
    return Array.from(new Set((String(text || '') + ' ' + added)
      .split(/\s+/).filter(Boolean))).join(' ');
  }

  /**
   * The words for what a field holds, where the list has them and they say
   * more than the value does.
   *
   * @param text - what the field holds
   * @param options - `[value, words]` of each
   * @returns the words, as text
   */
  static named(text: unknown, options: string[][]): string {
    const held = String(text || '').split(/\s+/).filter(Boolean);
    return options.filter((one: string[]): boolean => !!one[0] &&
      one[0] !== one[1] && one[0].split(' ').every((part: string) =>
      held.indexOf(part) >= 0)).map((one: string[]) => one[1]).join(', ');
  }

  // The lists of a drawn page whose field is in the same form.
  private static lists(doc: Json): Json[] {
    const all: Json[] = doc && doc.querySelectorAll
      ? Array.prototype.slice.call(doc.querySelectorAll('[data-adds]')) : [];
    return all.filter((list: Json): boolean => !!AddsField.fieldOf(list));
  }

  private static fieldOf(list: Json): Json {
    return list.form && list.form.elements[list.getAttribute('data-adds')];
  }

  // Writes the words of what a field holds under its list.
  private static name(list: Json): void {
    list.closest('p').querySelector('[data-adds-named]').textContent =
      AddsField.named(AddsField.fieldOf(list).value,
        Array.prototype.map.call(list.options, (one: Json): string[] =>
          [String(one.value), String(one.textContent)]) as string[][]);
  }

  /**
   * Names what every field holds, for a page whose forms were filled again.
   *
   * @param doc - the document
   */
  static names(doc: Json): void {
    AddsField.lists(doc).forEach(AddsField.name);
  }

  /**
   * Wires every such list of a drawn page.
   *
   * @param doc - the document
   * @returns how many lists were wired
   */
  static wire(doc: Json): number {
    const lists = AddsField.lists(doc);
    lists.forEach(function (list: Json): void {
      const field = AddsField.fieldOf(list);
      list.addEventListener('change', function (): void {
        field.value = AddsField.added(field.value, list.value);
        list.value = '';
        AddsField.name(list);
      });
      field.addEventListener('input', () => AddsField.name(list));
      AddsField.name(list);
    });
    return lists.length;
  }
}

export = AddsField;
